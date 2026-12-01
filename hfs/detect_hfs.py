"""Rejetto HFS CVE-2026-61500 (KEV 2026-11-30): forged admin cookie -> staging -> relay.

Input: list of dicts, synthetic HFS access logs (kind=http) and netflow (kind=flow).
Rules:
  HFS-01 admin API hit with a session cookie but no prior login from that IP (T1606.001)
  HFS-02 bulk upload into HFS from an external IP (T1105 / T1074.002 staging)
  HFS-03 HFS host opens connections to Check Point management ports (T1090.001 relay)
  CHAIN  HFS-01 then HFS-03 for the same server within 24h -> critical
"""
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network

LOGIN_PREFIX = "/~/api/login"  # HFS 3 login (loginSrp1/loginSrp2)
ADMIN_PREFIXES = ("/~/admin", "/~/api/set_config", "/~/api/add_account",
                  "/~/api/get_config", "/~/api/set_account")
CP_MGMT_PORTS = {18190, 18264, 19009, 18191}  # CPMI, ICA, CPM, CPD
UPLOAD_MIN_FILES = 5
CHAIN_WINDOW = timedelta(hours=24)


def _ts(e):
    return datetime.fromisoformat(e["ts"])


# RFC1918 only: is_global is False for the TEST-NET ranges the synthetic data uses
RFC1918 = [ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _external(ip):
    return not any(ip_address(ip) in n for n in RFC1918)


def admin_without_login(events):
    hits, logged_in = [], set()  # (server, src_ip) pairs with a successful login
    for e in sorted((e for e in events if e["kind"] == "http"), key=_ts):
        key = (e["server"], e["src_ip"])
        if e["path"].startswith(LOGIN_PREFIX) and e["status"] == 200:
            logged_in.add(key)
        elif (e["path"].startswith(ADMIN_PREFIXES) and e["status"] == 200
              and e.get("cookie") and key not in logged_in):
            hits.append({"rule": "HFS-01", "technique": "T1606.001", "server": e["server"],
                         "src_ip": e["src_ip"], "ts": e["ts"], "path": e["path"]})
    return hits


def bulk_upload(events):
    counts = {}
    for e in events:
        if (e["kind"] == "http" and e["method"] in ("PUT", "POST") and e["status"] in (200, 201)
                and e["path"].startswith("/uploads/") and _external(e["src_ip"])):
            counts.setdefault((e["server"], e["src_ip"]), []).append(e)
    return [{"rule": "HFS-02", "technique": "T1074.002", "server": s, "src_ip": ip,
             "files": len(v), "bytes": sum(x.get("bytes", 0) for x in v), "ts": v[0]["ts"]}
            for (s, ip), v in counts.items() if len(v) >= UPLOAD_MIN_FILES]


def relay_to_mgmt(events, hfs_hosts):
    return [{"rule": "HFS-03", "technique": "T1090.001", "server": e["src_ip"],
             "dst_ip": e["dst_ip"], "dst_port": e["dst_port"], "ts": e["ts"]}
            for e in events
            if e["kind"] == "flow" and e["src_ip"] in hfs_hosts and e["dst_port"] in CP_MGMT_PORTS]


def run(events, hfs_hosts):
    """hfs_hosts maps HFS server name -> its internal IP."""
    a = admin_without_login(events)
    findings = a + bulk_upload(events) + relay_to_mgmt(events, set(hfs_hosts.values()))
    seen = set()
    for hit in a:
        if (hit["server"], hit["src_ip"]) in seen:
            continue
        ip = hfs_hosts.get(hit["server"])
        relays = [f for f in findings if f["rule"] == "HFS-03" and f["server"] == ip
                  and timedelta(0) <= _ts(f) - _ts(hit) <= CHAIN_WINDOW]
        if relays:
            seen.add((hit["server"], hit["src_ip"]))
            findings.append({"rule": "CHAIN", "severity": "critical", "server": hit["server"],
                             "src_ip": hit["src_ip"], "ts": hit["ts"],
                             "mgmt_targets": sorted({r["dst_ip"] for r in relays})})
    return findings


if __name__ == "__main__":
    import json, sys
    from pathlib import Path
    path = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent / "events.json")
    data = json.loads(path.read_text())
    for f in run(data["events"], data["hfs_hosts"]):
        print(json.dumps(f))
