import json
from pathlib import Path

from hfs.detect_hfs import admin_without_login, bulk_upload, relay_to_mgmt, run

DATA = json.loads((Path(__file__).parent.parent / "hfs" / "events.json").read_text())
EVENTS, HOSTS = DATA["events"], DATA["hfs_hosts"]


def test_forged_cookie_admin_flagged_only_for_attacker():
    hits = admin_without_login(EVENTS)
    assert {h["src_ip"] for h in hits} == {"203.0.113.77"}
    assert all(h["technique"] == "T1606.001" for h in hits)


def test_admin_after_login_and_failed_cookie_are_quiet():
    hits = admin_without_login(EVENTS)
    assert "198.51.100.20" not in {h["src_ip"] for h in hits}  # logged in first
    assert "203.0.113.90" not in {h["src_ip"] for h in hits}   # 401, cookie rejected


def test_bulk_upload_external_only():
    hits = bulk_upload(EVENTS)
    assert len(hits) == 1 and hits[0]["files"] == 6 and hits[0]["src_ip"] == "203.0.113.77"


def test_relay_only_from_hfs_host_to_mgmt_ports():
    hits = relay_to_mgmt(EVENTS, set(HOSTS.values()))
    assert {(h["dst_ip"], h["dst_port"]) for h in hits} == {("10.30.1.10", 18190), ("10.30.1.11", 18264)}


def test_chain_fires_once_with_both_targets():
    chains = [f for f in run(EVENTS, HOSTS) if f["rule"] == "CHAIN"]
    assert len(chains) == 1
    assert chains[0]["mgmt_targets"] == ["10.30.1.10", "10.30.1.11"]


def test_no_chain_when_relay_precedes_admin_hit():
    early = [dict(e, ts="2026-11-20T00:00:00") if e["kind"] == "flow" else e for e in EVENTS]
    assert not [f for f in run(early, HOSTS) if f["rule"] == "CHAIN"]
