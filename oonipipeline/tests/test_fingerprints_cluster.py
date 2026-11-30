"""
Integration tests for fingerprints_updater.update_fingerprints against a real
multi-replica ClickHouse cluster (see docker-compose.cluster.yml), as
test_citizenlab_cluster.py does for citizenlab: a refresh issued against one
replica must reach every replica, and must replace what was there.

    pytest -m cluster tests/test_fingerprints_cluster.py
"""

import time

import pytest
from clickhouse_driver import Client as ClickhouseClient

from oonipipeline.tasks.updaters import fingerprints_updater as fp_updater


def _rows(prefix: str, n: int, scope: str) -> list:
    """n fingerprints as the CSV gives them: every value a string"""
    return [
        {
            "name": f"{prefix}_{i}",
            "scope": scope,
            "other_names": "",
            "location_found": "dns",
            "pattern_type": "full",
            "pattern": f"10.0.{i // 256}.{i % 256}",
            "confidence_no_fp": "5",
            "expected_countries": "ZZ",
            "source": "",
            "exp_url": "",
            "notes": "",
        }
        for i in range(n)
    ]


# The updater refuses fewer than 101 rows. B differs from A in size and names,
# so a node left with A's rows after the second run is caught.
CSV_A = {fp_updater.DNS_URL: _rows("dns_a", 150, "nat"), fp_updater.HTTP_URL: _rows("http_a", 120, "prov")}
CSV_B = {fp_updater.DNS_URL: _rows("dns_b", 110, "isp"), fp_updater.HTTP_URL: _rows("http_b", 130, "injb")}


def _names_on(url: str, table: str) -> set:
    click = ClickhouseClient.from_url(url)
    return {r[0] for r in click.execute(f"SELECT name FROM {table}")}


def _assert_names_eventually(url: str, table: str, expected: set, timeout: float = 10.0):
    # a short replication lag is normal; fail only on real divergence
    deadline = time.monotonic() + timeout
    names = _names_on(url, table)
    while names != expected and time.monotonic() < deadline:
        time.sleep(0.2)
        names = _names_on(url, table)
    assert names == expected, f"{table} on {url}: {len(names)} names, expected {len(expected)}"


def _update(monkeypatch, url: str, csv: dict) -> None:
    # copies: the updater converts confidence_no_fp in place
    monkeypatch.setattr(fp_updater, "fetch_csv", lambda u: [dict(r) for r in csv[u]])
    fp_updater.update_fingerprints(url)


@pytest.mark.cluster
def test_fingerprints_refresh_reaches_every_replica(clickhouse_cluster, monkeypatch):
    node_a_url, node_b_url = clickhouse_cluster

    _update(monkeypatch, node_a_url, CSV_A)
    for url in (node_a_url, node_b_url):
        _assert_names_eventually(url, "fingerprints_dns", {r["name"] for r in CSV_A[fp_updater.DNS_URL]})
        _assert_names_eventually(url, "fingerprints_http", {r["name"] for r in CSV_A[fp_updater.HTTP_URL]})

    # the next hourly run, through the other node: replaces, doesn't add
    _update(monkeypatch, node_b_url, CSV_B)
    for url in (node_a_url, node_b_url):
        _assert_names_eventually(url, "fingerprints_dns", {r["name"] for r in CSV_B[fp_updater.DNS_URL]})
        _assert_names_eventually(url, "fingerprints_http", {r["name"] for r in CSV_B[fp_updater.HTTP_URL]})


@pytest.mark.cluster
def test_fingerprints_tables_are_replicated_and_leave_no_tmp(clickhouse_cluster, monkeypatch):
    node_a_url, node_b_url = clickhouse_cluster
    _update(monkeypatch, node_a_url, CSV_A)

    for url in (node_a_url, node_b_url):
        click = ClickhouseClient.from_url(url)
        engines = dict(
            click.execute(
                "SELECT name, engine FROM system.tables WHERE database = currentDatabase() "
                "AND name LIKE 'fingerprints_%'"
            )
        )
        assert engines == {
            "fingerprints_dns": "ReplicatedReplacingMergeTree",
            "fingerprints_http": "ReplicatedReplacingMergeTree",
        }, f"{url}: {engines}"
