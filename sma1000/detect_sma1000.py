"""SonicWall SMA1000 CVE-2026-152654 (KEV 2026-12-28): management REST API authentication bypass.

An attacker who reaches the management interface can read the configuration and change security
settings without a login. If SSH is reachable, that can become control of the operating system.

Input: dict with synthetic, normalized data.
  admin_nets  networks allowed to manage the appliance
  appliances  name -> {ip, workstations, ssh}: address, workstation names its own directory
              logons use, and the approved SSH settings {enabled, allowed_hosts, keys}
  events      kind=login   admin console login (appliance, src_ip, ok)
              kind=api     management REST API request (appliance, src_ip, method, status)
              kind=config  SSH settings read from the appliance on a schedule (appliance, ssh)
              kind=ssh     accepted SSH login (appliance, src_ip, user, key)
              kind=logon   Windows event 4624 type 3 on a domain controller (src_ip, user, workstation)
Rules:
  SMA-01 successful API request with no admin login from that IP in the 8h before it (T1190)
         high from outside admin_nets, medium from inside
  SMA-02 SSH settings are wider than the approved baseline (T1098.004 for keys, T1021.004 for access)
  SMA-03 SSH login from outside admin_nets or with a key that is not approved (T1021.004)
  SMA-04 domain logon from the appliance IP with an unexpected workstation name (T1078.002)
  CHAIN  SMA-01, then SMA-02, 03 or 04 on the same appliance within 24h -> critical
"""
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network

SESSION = timedelta(hours=8)
CHAIN_WINDOW = timedelta(hours=24)


def _ts(e):
    return datetime.fromisoformat(e["ts"])


def _ip(text):
    ip = ip_address(text)
    return getattr(ip, "ipv4_mapped", None) or ip  # logs can show ::ffff:10.0.0.1


def _is_admin(ip, data):
    return any(_ip(ip) in ip_network(n) for n in data["admin_nets"])


def _of(data, kind):
    return sorted((e for e in data["events"] if e["kind"] == kind), key=_ts)


def api_without_login(data):
    logins = [e for e in _of(data, "login") if e["ok"]]
    groups = {}
    for e in _of(data, "api"):
        if not 200 <= e["status"] < 300:
            continue
        if any(x["appliance"] == e["appliance"] and _ip(x["src_ip"]) == _ip(e["src_ip"])
               and timedelta(0) <= _ts(e) - _ts(x) <= SESSION for x in logins):
            continue
        groups.setdefault((e["appliance"], str(_ip(e["src_ip"])), e["ts"][:10]), []).append(e)
    return [{"rule": "SMA-01", "severity": "medium" if _is_admin(ip, data) else "high",
             "technique": "T1190", "appliance": box, "ts": hits[0]["ts"], "last_ts": hits[-1]["ts"],
             "src_ip": ip, "requests": len(hits), "methods": sorted({e["method"] for e in hits})}
            for (box, ip, _), hits in groups.items()]


def ssh_drift(data):
    seen, out = set(), []
    for e in _of(data, "config"):
        approved, now = data["appliances"][e["appliance"]]["ssh"], e["ssh"]
        found = [("T1021.004", "enabled", True)] if now["enabled"] and not approved["enabled"] else []
        found += [("T1021.004", "allowed_hosts", h) for h in now["allowed_hosts"]
                  if h not in approved["allowed_hosts"]]
        found += [("T1098.004", "keys", k) for k in now["keys"] if k not in approved["keys"]]
        for technique, setting, value in found:
            if (e["appliance"], setting, value) not in seen:  # report each change once
                seen.add((e["appliance"], setting, value))
                out.append({"rule": "SMA-02", "severity": "high", "technique": technique,
                            "appliance": e["appliance"], "ts": e["ts"], "setting": setting,
                            "added": value})
    return out


def odd_ssh_login(data):
    out = []
    for e in _of(data, "ssh"):
        why = [] if _is_admin(e["src_ip"], data) else ["source outside admin networks"]
        if e["key"] not in data["appliances"][e["appliance"]]["ssh"]["keys"]:
            why.append("key not approved")
        if why:
            out.append({"rule": "SMA-03", "severity": "high", "technique": "T1021.004",
                        "appliance": e["appliance"], "ts": e["ts"], "src_ip": e["src_ip"],
                        "user": e["user"], "why": why})
    return out


def odd_domain_logon(data):
    boxes = {_ip(a["ip"]): (name, {w.upper() for w in a["workstations"]})
             for name, a in data["appliances"].items()}
    out = []
    for e in _of(data, "logon"):
        name, expected = boxes.get(_ip(e["src_ip"]), (None, set()))
        if name and e["workstation"].upper() not in expected:
            out.append({"rule": "SMA-04", "severity": "high", "technique": "T1078.002",
                        "appliance": name, "ts": e["ts"], "user": e["user"],
                        "workstation": e["workstation"]})
    return out


def run(data):
    entry = api_without_login(data)
    after = ssh_drift(data) + odd_ssh_login(data) + odd_domain_logon(data)
    chains = []
    for box in sorted({f["appliance"] for f in entry}):
        # Compare with both ends of the entry activity: it can continue for hours.
        linked = [(a, b) for a in entry for b in after if a["appliance"] == b["appliance"] == box
                  and _ts(a) <= _ts(b) <= datetime.fromisoformat(a["last_ts"]) + CHAIN_WINDOW]
        if linked:
            chains.append({"rule": "CHAIN", "severity": "critical", "appliance": box,
                           "ts": min(a["ts"] for a, _ in linked),
                           "rules": sorted({f["rule"] for pair in linked for f in pair})})
    return entry + after + chains


if __name__ == "__main__":
    import json, sys
    from pathlib import Path
    path = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent / "events.json")
    for f in run(json.loads(path.read_text())):
        print(json.dumps(f))
