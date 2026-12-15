import json
from pathlib import Path

from teamcity.detect_teamcity import agent_id_probe, run, token_mismatch, unknown_agent_ip

DATA = json.loads((Path(__file__).parent.parent / "teamcity" / "events.json").read_text())
EVENTS, INV = DATA["events"], DATA["agent_inventory"]


def test_token_mismatch_flags_takeover_not_empty_token_reinstall():
    hits = token_mismatch(EVENTS)
    assert [(h["agent_id"], h["agent"]) for h in hits] == [(3, "win-release-03")]


def test_probe_only_external_ip_with_5_plus_ids():
    hits = agent_id_probe(EVENTS)
    assert len(hits) == 1 and hits[0]["src_ip"] == "203.0.113.66"
    assert hits[0]["agent_ids"] == [1, 2, 3, 4, 5, 6, 7]


def test_probe_spread_over_more_than_10_min_is_quiet():
    slow = [dict(e, ts=f"2026-12-11T1{i}:00:00") for i, e in enumerate(
        e for e in EVENTS if e["kind"] == "http" and e["src_ip"] == "203.0.113.66")]
    assert agent_id_probe(slow) == []


def test_unknown_ip_only_for_hijacked_agent():
    hits = unknown_agent_ip(EVENTS, INV)
    assert [(h["agent_id"], h["src_ip"]) for h in hits] == [(3, "203.0.113.66")]


def test_chain_counts_only_builds_after_takeover():
    chains = [f for f in run(EVENTS, INV) if f["rule"] == "CHAIN"]
    assert len(chains) == 1
    assert chains[0]["builds"] == ["release-signing #219"] and chains[0]["secure_params"] == 5


def test_benign_only_data_is_silent():
    benign = [e for e in EVENTS if "203.0.113.66" not in (e.get("src_ip") or "")
              and e.get("build") != "release-signing #219"]
    assert run(benign, INV) == []


def test_build_without_secure_params_does_not_chain():
    no_secrets = [dict(e, secure_params=0) if e["kind"] == "build" else e for e in EVENTS]
    assert not [f for f in run(no_secrets, INV) if f["rule"] == "CHAIN"]
