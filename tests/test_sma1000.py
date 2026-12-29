import copy
import json
from pathlib import Path

import pytest

from sma1000.detect_sma1000 import api_without_login, odd_domain_logon, odd_ssh_login, run, ssh_drift

DATA = json.loads((Path(__file__).parent.parent / "sma1000" / "events.json").read_text())
IP = "10.60.1.20"


@pytest.fixture
def data():
    return copy.deepcopy(DATA)


def _only(data, *events):
    data["events"] = [{"appliance": "sma-01", **e} for e in events]
    return data


def _login(ts, ip=IP, ok=True):
    return {"kind": "login", "ts": ts, "src_ip": ip, "ok": ok}


def _api(ts, ip=IP, status=200):
    return {"kind": "api", "ts": ts, "src_ip": ip, "method": "GET", "status": status}


def test_api_without_login_severity(data):
    assert [(h["src_ip"], h["severity"], h["methods"]) for h in api_without_login(data)] == [
        ("10.60.1.30", "medium", ["GET"]), ("203.0.113.60", "high", ["GET", "PUT"])]


@pytest.mark.parametrize("login, hits", [
    (_login("2026-12-22T01:00:00"), 0),
    (_login("2026-12-22T01:00:00", ip="::ffff:10.60.1.20"), 0),
    (_login("2026-12-22T01:00:00", ok=False), 1),
    (_login("2026-12-22T03:00:00"), 1),                          # login came after the request
    (_login("2026-12-21T17:00:00"), 1),                          # older than 8h
    ({**_login("2026-12-22T01:00:00"), "appliance": "sma-02"}, 1),
])
def test_only_an_earlier_login_on_the_same_box_explains_the_request(data, login, hits):
    assert len(api_without_login(_only(data, login, _api("2026-12-22T02:00:00")))) == hits


def test_rejected_api_request_is_ignored(data):
    assert api_without_login(_only(data, _api("2026-12-22T02:00:00", status=401))) == []


def test_known_gap_attacker_behind_the_same_ip_as_a_logged_in_admin(data):
    assert api_without_login(_only(data, _login("2026-12-22T01:00:00"),
                                   _api("2026-12-22T02:00:00"))) == []


def test_ssh_drift_reported_once_per_change(data):
    assert [(h["ts"], h["setting"], h["added"], h["technique"]) for h in ssh_drift(data)] == [
        ("2026-12-22T03:00:00", "allowed_hosts", "0.0.0.0/0", "T1021.004"),
        ("2026-12-22T03:00:00", "keys", "SHA256:unknown-1", "T1098.004")]


def test_ssh_turned_on_is_drift_and_turned_off_is_not(data):
    data["appliances"]["sma-01"]["ssh"]["enabled"] = False
    assert "enabled" in [h["setting"] for h in ssh_drift(data)]
    off = {"kind": "config", "ts": "2026-12-22T03:00:00",
           "ssh": {"enabled": False, "allowed_hosts": [], "keys": []}}
    assert ssh_drift(_only(copy.deepcopy(DATA), off)) == []


def test_ssh_login_reasons(data):
    assert [(h["src_ip"], len(h["why"])) for h in odd_ssh_login(data)] == [("203.0.113.61", 2)]
    unknown_key = {"kind": "ssh", "ts": "2026-12-22T02:00:00", "src_ip": IP, "user": "root", "key": "x"}
    assert odd_ssh_login(_only(data, unknown_key))[0]["why"] == ["key not approved"]


def test_domain_logon_only_for_appliance_ip_and_odd_name(data):
    assert [(h["appliance"], h["workstation"]) for h in odd_domain_logon(data)] == [("sma-01", "KALI")]


def test_chain_only_on_attacked_appliance(data):
    assert [(f["appliance"], f["rules"]) for f in run(data) if f["rule"] == "CHAIN"] == [
        ("sma-01", ["SMA-01", "SMA-02", "SMA-03", "SMA-04"])]


@pytest.mark.parametrize("ts, chained", [
    ("2026-12-23T02:03:00", True), ("2026-12-23T02:03:01", False), ("2026-12-22T01:59:59", False)])
def test_chain_window_runs_from_first_to_last_request(data, ts, chained):
    attack = [e for e in data["events"] if e["kind"] == "api" and e["src_ip"] == "203.0.113.60"]
    logon = {"kind": "logon", "ts": ts, "src_ip": "10.60.9.5", "user": "svc-ldap", "workstation": "KALI"}
    data["events"] = [*attack, logon]
    assert any(f["rule"] == "CHAIN" for f in run(data)) is chained
