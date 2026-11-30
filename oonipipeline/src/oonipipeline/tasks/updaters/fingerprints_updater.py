"""
Fetch fingerprints from https://github.com/ooni/blocking-fingerprints
Populate the replicated fingerprints_dns and fingerprints_http tables. Each
run loads a temporary table and swaps it in with REPLACE PARTITION, which
reaches every replica.

Run by the hourly_updaters Airflow DAG (dags/updaters.py).
"""

from argparse import Namespace
from urllib.request import urlopen
import logging
import csv

from clickhouse_driver import Client as Clickhouse

from ...db.create_tables import (
    FINGERPRINT_COLUMN_NAMES,
    FINGERPRINT_SCOPES_DNS,
    FINGERPRINT_SCOPES_HTTP,
    format_fingerprints_columns,
    format_fingerprints_create_query,
)

# from analysis.metrics import setup_metrics

BASE_URL = "https://raw.githubusercontent.com/"
HTTP_URL = f"{BASE_URL}/ooni/blocking-fingerprints/main/fingerprints_http.csv"
DNS_URL = f"{BASE_URL}/ooni/blocking-fingerprints/main/fingerprints_dns.csv"


log = logging.getLogger("analysis.fingerprints_updater")
# metrics = setup_metrics(name="fingerprints_updater")
progress_cnt = 0


def progress(msg: str) -> None:
    global progress_cnt
    # metrics.gauge("fingerprints_update_progress", progress_cnt)
    log.info(f"{progress_cnt} {msg}")
    progress_cnt += 1


# @metrics.timer("fetch_csv")
def fetch_csv(url):
    resp = urlopen(url)
    if resp.status != 200:
        raise Exception(f"Failed to fetch {url}")
    lines = [x.decode("utf-8") for x in resp.readlines()]
    log.info(f"Fetched {len(lines)} lines")
    rows = csv.DictReader(lines)
    return [r for r in rows]


def _fill_tmp_table(click, table_name: str, scopes: list, url: str) -> None:
    """
    Fill {table_name}_tmp, a TEMPORARY table of this connection, from url.
    The replicated table is left untouched until the caller swaps the rows in.
    """
    # CREATE is DDL, so it needs ON CLUSTER to reach every replica; a no-op
    # once the table exists.
    click.execute(format_fingerprints_create_query(table_name, scopes))

    # TEMPORARY TABLE: scoped to this one connection, dropped automatically.
    # REPLACE PARTITION needs the same columns and ORDER BY as the table.
    click.execute(f"DROP TEMPORARY TABLE IF EXISTS {table_name}_tmp")
    click.execute(
        f"""CREATE TEMPORARY TABLE {table_name}_tmp
        {format_fingerprints_columns(scopes)}
        ENGINE = ReplacingMergeTree
        ORDER BY name"""
    )
    progress(f"{table_name}_tmp recreated")

    log.info(f"Ingesting {url}")
    data = fetch_csv(url)
    for row in data:
        row["confidence_no_fp"] = int(row["confidence_no_fp"])
    progress("CSV data fetched")

    col_str = ", ".join(FINGERPRINT_COLUMN_NAMES)
    click.execute(f"INSERT INTO {table_name}_tmp ({col_str}) VALUES", data)
    progress(f"{table_name}_tmp filled")

    r = click.execute(f"SELECT count() FROM {table_name}_tmp")
    row_cnt = r[0][0]
    assert isinstance(row_cnt, int)
    assert 100 < row_cnt < 50_000


def update_fingerprints(clickhouse_url: str) -> None:
    progress("starting")
    # assert not conf.dry_run, "Dry run mode not supported"
    click = Clickhouse.from_url(clickhouse_url)

    _fill_tmp_table(click, "fingerprints_dns", FINGERPRINT_SCOPES_DNS, DNS_URL)
    _fill_tmp_table(click, "fingerprints_http", FINGERPRINT_SCOPES_HTTP, HTTP_URL)

    for table_name in ("fingerprints_dns", "fingerprints_http"):
        log.info(f"Swapping {table_name}")
        # No PARTITION BY, so the whole table is one partition, tuple().
        # alter_sync=2 waits for every replica and fails with UNFINISHED if
        # one is offline.
        click.execute(
            f"ALTER TABLE {table_name} REPLACE PARTITION tuple() FROM {table_name}_tmp "
            "SETTINGS alter_sync = 2"
        )
        progress(f"{table_name} ready")
