from pathlib import Path

import pytest

from movabletype.detect_movabletype import load, parse, run

LOG = Path(__file__).resolve().parent.parent / "movabletype" / "access.log"
LINES = LOG.read_text().splitlines()


def _hits(rule, lines=LINES):
    return [f for f in run([parse(x) for x in lines]) if f["rule"] == rule]


def _line(request, status=200, ip="203.0.113.50", ts="22/Dec/2026:02:10:00 +0000", size=10):
    return f'{ip} - - [{ts}] "{request} HTTP/1.1" {status} {size} "-" "x"'


def test_wizard_reached_is_high_and_blocked_scan_is_low():
    assert [(f["src_ip"], f["severity"], f["reached"]) for f in _hits("MT-01")] == [
        ("198.51.100.9", "low", 0), ("203.0.113.50", "high", 2)]


@pytest.mark.parametrize("path", ["/mt/mt-wizard.cgi", "/mt/MT-Wizard.cgi", "/mt/mt%2Dwizard.cgi",
                                  "/mt/mt-wizard.cgi/x?a=1"])
def test_wizard_path_variants_match(path):
    assert len(_hits("MT-01", [_line(f"POST {path}")])) == 1


@pytest.mark.parametrize("path", ["/search?q=/mt-wizard.cgi", "/mt/mt-wizard.cgi.bak", "/docs/mt-wizard"])
def test_wizard_name_elsewhere_does_not_match(path):
    assert _hits("MT-01", [_line(f"GET {path}")]) == []


def test_oracle_is_high_and_varied_front_end_is_medium():
    assert [(f["src_ip"], f["severity"]) for f in _hits("MT-02")] == [
        ("192.0.2.30", "medium"), ("203.0.113.77", "high")]


def test_paging_through_one_list_is_not_many_questions():
    assert "192.0.2.31" not in [f["src_ip"] for f in _hits("MT-02")]


def test_nineteen_questions_stay_below_the_threshold():
    attack = [x for x in LINES if x.startswith("203.0.113.77")]
    assert _hits("MT-02", attack[:19]) == []
    assert len(_hits("MT-02", attack[:20])) == 1


def _guess(i, size):
    return _line(f"GET /mt/mt-data-api.cgi/v7/sites/1/entries?filter=g{i}", size=size,
                 ts=f"22/Dec/2026:04:00:{i:02d} +0000")


def test_manual_probes_before_the_guessing_do_not_lower_severity():
    lines = [_guess(i, 100 + i) for i in range(3)] + [_guess(i, 41) for i in range(3, 40)]
    assert [f["severity"] for f in _hits("MT-02", lines)] == ["high"]


def test_first_yes_after_the_threshold_still_raises_severity():
    lines = [_guess(i, 1312 if i == 45 else 41) for i in range(50)]
    assert [f["severity"] for f in _hits("MT-02", lines)] == ["high"]
    assert [f["severity"] for f in _hits("MT-02", lines[:40])] == ["low"]


def test_known_gap_slow_oracle_is_missed():
    slow = [_line(f"GET /mt/mt-data-api.cgi/v7/sites/1/entries?filter=g{i}",
                  ts=f"22/Dec/2026:04:{i:02d}:00 +0000") for i in range(40)]
    assert _hits("MT-02", slow) == []


def test_new_script_after_wizard_is_critical_even_from_another_ip():
    assert [(f["path"], f["src_ip"], f["wizard_ip"]) for f in _hits("MT-03")] == [
        ("/assets/cache7.php", "203.0.113.51", "203.0.113.50")]


def test_new_script_without_reached_wizard_does_not_fire():
    assert _hits("MT-03", [x for x in LINES if not x.startswith("203.0.113.50")]) == []


def test_later_wizard_hit_from_same_ip_can_start_the_chain():
    lines = [_line("POST /mt/mt-wizard.cgi"),
             _line("POST /mt/mt-wizard.cgi", ts="25/Dec/2026:02:10:00 +0000"),
             _line("GET /x.php", ts="25/Dec/2026:02:20:00 +0000")]
    assert len(_hits("MT-03", lines)) == 1


def test_bad_lines_are_skipped_and_reported(tmp_path, capsys):
    log = tmp_path / "a.log"
    log.write_text('garbage\n203.0.113.5 - - [22/Dec/2026:02:10:00 +0000] "-" 408 0\n' + LINES[0] + "\n")
    assert len(load([log])) == 1
    assert "skipped 2 lines" in capsys.readouterr().err
