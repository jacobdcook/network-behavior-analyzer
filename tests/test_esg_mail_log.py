import copy
import json
from pathlib import Path

import pytest

from esg.detect_esg import (SHELL, deleted_log_lines, odd_egress, run, shell_in_metadata,
                            untrusted_admin_ui)

DATA = json.loads((Path(__file__).parent.parent / "esg" / "events.json").read_text())


@pytest.fixture
def data():
    return copy.deepcopy(DATA)


def test_shell_syntax_in_sender_only(data):
    assert [(h["line_id"], h["field"]) for h in shell_in_metadata(data)] == [
        (103, "sender"), (104, "sender")]


@pytest.mark.parametrize("text", ["a;curl http://x", "a|/bin/sh", "a${IFS}b", "x & python3 -c 1",
                                  "a;bash -i"])
def test_shell_pattern_hits(text):
    assert SHELL.search(text)


@pytest.mark.parametrize("text", ["Invoice; please review", "R&D | Q4", "o'brien+q&a@x.example",
                                  "$5 (net)", "ship; shipping today", "news; curls and perms"])
def test_shell_pattern_ignores_normal_mail(text):
    assert not SHELL.search(text)


def test_admin_ui_ignores_denied_and_trusted(data):
    assert [(h["src_ip"], h["ts"]) for h in untrusted_admin_ui(data)] == [
        ("203.0.113.77", "2026-12-14T10:00:40")]


def test_deleted_lines_found_but_rotation_ignored(data):
    hits = deleted_log_lines(data)
    assert [(h["appliance"], h["missing_line_ids"]) for h in hits] == [("esg-01", [103, 104])]


def test_whole_log_wiped_is_reported(data):
    data["appliance_export"]["esg-02"] = []
    hit = [h for h in deleted_log_lines(data) if h["appliance"] == "esg-02"][0]
    assert hit["missing_line_ids"] == [200, 201, 202]


def test_egress_ignores_mail_and_update_traffic(data):
    assert [h["dst"] for h in odd_egress(data)] == ["203.0.113.88:8443"]


def test_chain_only_on_attacked_appliance(data):
    chains = [f for f in run(data) if f["rule"] == "CHAIN"]
    assert [(c["appliance"], c["rules"]) for c in chains] == [
        ("esg-01", ["ESG-01", "ESG-02", "ESG-03", "ESG-04"])]


def test_no_chain_when_egress_is_a_day_later(data):
    data["appliance_export"]["esg-01"] += [103, 104]
    for e in data["events"]:
        if e.get("dst_port") == 8443:
            e["ts"] = "2026-12-16T10:01:10"
    assert "CHAIN" not in {f["rule"] for f in run(data)}


def test_benign_appliance_is_silent(data):
    data["events"] = [e for e in data["events"] if e["appliance"] == "esg-02"]
    del data["appliance_export"]["esg-01"]
    assert run(data) == []
