"""TeamCity CVE-2026-136858 (KEV 2026-12-10): unauthenticated build-agent impersonation.

An attacker who can reach the server over HTTP(S) and knows a valid agent ID (IDs usually
count up from 1) can register as that existing agent. The prize is what agents receive:
build parameters, secure values (passwords, tokens) and source checkouts.

Input: list of dicts, synthetic TeamCity server data.
  kind=server_log    teamcity-server.log lines (message field)
  kind=http          reverse-proxy log for /app/agents/* (src_ip, agent_id)
  kind=agent_connect agent session accepted (agent_id, src_ip)
  kind=build         build assigned to an agent (agent_id, build, secure_params)
Rules:
  TC-01 server log: agent registered with a NEW non-empty auth token for an existing agent (T1078)
  TC-02 one external IP touches 5+ distinct agent IDs under /app/agents within 10 min (T1595)
  TC-03 agent session from an IP that is not in that agent's inventory (T1078)
  CHAIN TC-01 or TC-03 on an agent, then a build with secure params on it within 24h -> critical
"""
import re
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network

TOKEN_MISMATCH = re.compile(
    r'agent "?(?P<name>[^"]+?)"? \(id=(?P<id>\d+)\).*of the existing agent, but different '
    r'authorization token "(?P<token>[^"]*)"', re.I)
PROBE_MIN_IDS = 5
PROBE_WINDOW = timedelta(minutes=10)
CHAIN_WINDOW = timedelta(hours=24)
RFC1918 = [ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _ts(e):
    return datetime.fromisoformat(e["ts"])


def _external(ip):
    return not any(ip_address(ip) in n for n in RFC1918)


def token_mismatch(events):
    hits = []
    for e in events:
        m = e["kind"] == "server_log" and TOKEN_MISMATCH.search(e["message"])
        if m and m["token"]:  # empty token = agent upgrade/reinstall noise, per vendor guidance
            hits.append({"rule": "TC-01", "technique": "T1078", "agent_id": int(m["id"]),
                         "agent": m["name"], "src_ip": e.get("src_ip"), "ts": e["ts"]})
    return hits


def agent_id_probe(events):
    by_ip = {}
    for e in sorted((e for e in events if e["kind"] == "http"), key=_ts):
        if e["path"].startswith("/app/agents") and _external(e["src_ip"]):
            by_ip.setdefault(e["src_ip"], []).append(e)
    hits = []
    for ip, reqs in by_ip.items():
        for i, first in enumerate(reqs):
            ids = {r["agent_id"] for r in reqs[i:] if _ts(r) - _ts(first) <= PROBE_WINDOW}
            if len(ids) >= PROBE_MIN_IDS:
                hits.append({"rule": "TC-02", "technique": "T1595", "src_ip": ip,
                             "agent_ids": sorted(ids), "ts": first["ts"]})
                break
    return hits


def unknown_agent_ip(events, inventory):
    """inventory maps agent_id (str) -> list of IPs that agent normally connects from."""
    return [{"rule": "TC-03", "technique": "T1078", "agent_id": e["agent_id"],
             "src_ip": e["src_ip"], "ts": e["ts"]}
            for e in events
            if e["kind"] == "agent_connect"
            and e["src_ip"] not in inventory.get(str(e["agent_id"]), [])]


def run(events, inventory):
    flags = token_mismatch(events) + unknown_agent_ip(events, inventory)
    findings = flags + agent_id_probe(events)
    builds = [e for e in events if e["kind"] == "build" and e.get("secure_params", 0) > 0]
    for agent_id in sorted({f["agent_id"] for f in flags}):
        start = min(_ts(f) for f in flags if f["agent_id"] == agent_id)
        exposed = [b for b in builds if b["agent_id"] == agent_id
                   and timedelta(0) <= _ts(b) - start <= CHAIN_WINDOW]
        if exposed:
            findings.append({"rule": "CHAIN", "severity": "critical", "agent_id": agent_id,
                             "ts": start.isoformat(), "builds": [b["build"] for b in exposed],
                             "secure_params": sum(b["secure_params"] for b in exposed)})
    return findings


if __name__ == "__main__":
    import json, sys
    from pathlib import Path
    path = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent / "events.json")
    data = json.loads(path.read_text())
    for f in run(data["events"], data["agent_inventory"]):
        print(json.dumps(f))
