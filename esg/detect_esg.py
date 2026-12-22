"""Barracuda ESG CVE-2026-151754 (KEV 2026-12-17): command injection through the mail log.

Crafted mail metadata is written to the appliance's mail log. An unauthenticated web endpoint
later processes that log entry and runs the metadata as an OS command. Barracuda saw attackers
get root, install persistent files and remove log entries, so these rules use data that lives
OFF the appliance.

Input: dict with synthetic data.
  events            kind=syslog  off-box copy of the mail log (appliance, line_id, sender, helo, ...)
                    kind=web     firewall/proxy log for the admin UI (appliance, src_ip, action)
                    kind=flow    outbound connection from the appliance (dst_ip, dst_port)
  appliance_export  appliance -> line_ids still present in the log on the box
  admin_nets        networks allowed to reach the admin UI
  egress_allow      destination networks the appliance needs (updates, support)
Rules:
  ESG-01 shell syntax inside mail metadata (T1190)
  ESG-02 allowed connection to the admin UI from outside admin_nets (T1190)
  ESG-03 lines in the off-box copy that are gone from the appliance (T1070)
  ESG-04 appliance connects out on a non-mail port to a host not in egress_allow (T1071)
  CHAIN  ESG-01 or ESG-02, then ESG-03 or ESG-04 on the same appliance within 24h -> critical
"""
import re
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network

FIELDS = ("sender", "recipient", "helo", "subject")
# $ ` | & are legal in an address local part, so single characters are not enough to alert on.
SHELL = re.compile(
    r"\$\([^)]+\)|`[^`]+`|\$\{IFS\}|"
    r"[;|&]\s*(?:/(?:usr/)?bin/)?(?:ba|da)?(?:sh|curl|wget|nc|python3?|perl|chmod|crontab|sed|rm)\b"
    r"(?=\s|\$|$)", re.I)
NORMAL_PORTS = {25, 53, 123}
CHAIN_WINDOW = timedelta(hours=24)


def _ts(e):
    return datetime.fromisoformat(e["ts"])


def _in(ip, nets):
    return any(ip_address(ip) in ip_network(n) for n in nets)


def _of(data, kind):
    return [e for e in data["events"] if e["kind"] == kind]


def shell_in_metadata(data):
    return [{"rule": "ESG-01", "technique": "T1190", "appliance": e["appliance"], "ts": e["ts"],
             "line_id": e["line_id"], "field": f, "value": e[f]}
            for e in _of(data, "syslog") for f in FIELDS if SHELL.search(e.get(f) or "")]


def untrusted_admin_ui(data):
    return [{"rule": "ESG-02", "technique": "T1190", "appliance": e["appliance"], "ts": e["ts"],
             "src_ip": e["src_ip"]}
            for e in _of(data, "web")
            if e["action"] == "allow" and not _in(e["src_ip"], data["admin_nets"])]


def deleted_log_lines(data):
    hits = []
    for box, kept in data["appliance_export"].items():
        kept = set(kept)
        sent = sorted((e for e in _of(data, "syslog") if e["appliance"] == box), key=_ts)
        # Lines older than the oldest one still on the box are normal log rotation.
        start = next((i for i, e in enumerate(sent) if e["line_id"] in kept), 0)
        gone = [e for e in sent[start:] if e["line_id"] not in kept]
        if gone:
            hits.append({"rule": "ESG-03", "technique": "T1070", "appliance": box,
                         "ts": gone[-1]["ts"], "missing_line_ids": [e["line_id"] for e in gone]})
    return hits


def odd_egress(data):
    return [{"rule": "ESG-04", "technique": "T1071", "appliance": e["appliance"], "ts": e["ts"],
             "dst": f"{e['dst_ip']}:{e['dst_port']}"}
            for e in _of(data, "flow")
            if e["dst_port"] not in NORMAL_PORTS and not _in(e["dst_ip"], data["egress_allow"])]


def run(data):
    entry = shell_in_metadata(data) + untrusted_admin_ui(data)
    after = deleted_log_lines(data) + odd_egress(data)
    chains = []
    for box in sorted({f["appliance"] for f in entry}):
        pairs = [(a, b) for a in entry for b in after if a["appliance"] == b["appliance"] == box
                 and timedelta(0) <= _ts(b) - _ts(a) <= CHAIN_WINDOW]
        if pairs:
            chains.append({"rule": "CHAIN", "severity": "critical", "appliance": box,
                           "ts": min(a["ts"] for a, _ in pairs),
                           "rules": sorted({f["rule"] for p in pairs for f in p})})
    return entry + after + chains


if __name__ == "__main__":
    import json, sys
    from pathlib import Path
    path = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent / "events.json")
    for f in run(json.loads(path.read_text())):
        print(json.dumps(f))
