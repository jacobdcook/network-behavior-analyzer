"""Movable Type CVE-2026-125615 and CVE-2026-144980 (both KEV 2026-12-23): web access log hunt.

Input: Apache/nginx combined access logs.
Rules:
  MT-01 request to mt-wizard.cgi from outside the admin networks (T1190)
        high if the server ran it, low if it was blocked or missing
  MT-02 one IP asks one Data API list endpoint 20+ different questions in 10 minutes (T1190)
        high if two answer shapes (status + size) make up 80%+, which is how a yes/no oracle looks
  MT-03 script path answers 2xx for the first time within 24h after an MT-01 high (T1505.003)
"""
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qsl, unquote

ADMIN_NETS = [ipaddress.ip_network("10.20.0.0/24")]
# Scripts that ship with Movable Type. Add yours if mt-config.cgi renames them.
MT_SCRIPTS = {"mt.cgi", "mt-wizard.cgi", "mt-data-api.cgi", "mt-search.cgi", "mt-comments.cgi",
              "mt-tb.cgi", "mt-check.cgi", "mt-upgrade.cgi", "mt-xmlrpc.cgi", "mt-atom.cgi",
              "mt-feed.cgi", "mt-cp.cgi", "mt-ftsearch.cgi", "mt-shared-preview.cgi"}
NOT_REACHED = {301, 308, 403, 404, 410}  # a 500 stays in: an injected command can still have run
PAGING = {"offset", "limit"}
MIN_QUERIES = 20
ORACLE_SHARE = 0.8
SEVERITIES = ("low", "medium", "high")
QUERY_WINDOW = timedelta(minutes=10)
CHAIN_WINDOW = timedelta(hours=24)

LINE = re.compile(r'(\S+) \S+ .*?\[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)')
WIZARD = re.compile(r"/mt-wizard\.cgi(?:/|$)")
LIST_ENDPOINT = re.compile(r"/mt-data-api\.cgi/v\d+/(?:.+/)?[a-z_]+/?$")  # ends in a name, not an ID
SCRIPT = re.compile(r".*?/([^/]+\.(?:php\d?|phtml|cgi|pl|jsp|aspx?))(?=/|$)")


def parse(line):
    m = LINE.match(line)
    request = m[3].split(" ") if m else []
    if len(request) < 2:
        return None
    path, _, query = request[1].partition("?")
    return {"ip": m[1], "ts": datetime.strptime(m[2], "%d/%b/%Y:%H:%M:%S %z"), "method": request[0],
            "path": unquote(path).lower(), "query": query, "status": int(m[4]), "size": m[5]}


def is_admin(ip):
    try:
        return any(ipaddress.ip_address(ip) in net for net in ADMIN_NETS)
    except ValueError:  # hostname instead of an address
        return False


def wizard_hits(rows):
    by_ip = defaultdict(list)
    for r in rows:
        if WIZARD.search(r["path"]) and not is_admin(r["ip"]):
            by_ip[r["ip"]].append(r)
    for ip, hits in by_ip.items():
        reached = [r for r in hits if r["status"] not in NOT_REACHED]
        yield {"rule": "MT-01", "severity": "high" if reached else "low", "technique": "T1190",
               "src_ip": ip, "ts": (reached or hits)[0]["ts"], "requests": len(hits),
               "reached": len(reached), "methods": sorted({r["method"] for r in hits})}


def list_oracles(rows):
    groups = defaultdict(list)
    for r in rows:
        if LIST_ENDPOINT.search(r["path"]) and not is_admin(r["ip"]):
            groups[r["ip"], r["path"]].append(r)
    for (ip, path), hits in groups.items():
        window, questions, answers, worst = deque(), Counter(), Counter(), None
        for r in hits:
            question = tuple(sorted(p for p in parse_qsl(r["query"], True) if p[0] not in PAGING))
            window.append((r["ts"], question, (r["status"], r["size"])))
            questions[question] += 1
            answers[window[-1][2]] += 1
            while r["ts"] - window[0][0] > QUERY_WINDOW:
                _, old_question, old_answer = window.popleft()
                for counter, key in ((questions, old_question), (answers, old_answer)):
                    counter[key] -= 1
                    if not counter[key]:
                        del counter[key]
            if len(questions) < MIN_QUERIES:
                continue
            # Check every window: the first "yes" can come long after query 20.
            top_two = sum(n for _, n in answers.most_common(2)) / len(window)
            severity = "low" if len(answers) == 1 else "high" if top_two >= ORACLE_SHARE else "medium"
            if worst is None or SEVERITIES.index(severity) > SEVERITIES.index(worst["severity"]):
                worst = {"rule": "MT-02", "severity": severity, "technique": "T1190", "src_ip": ip,
                         "ts": window[0][0], "path": path, "questions": len(questions),
                         "answer_shapes": len(answers), "top_two_share": round(top_two, 2)}
        if worst:
            yield worst


def new_scripts(rows):
    first_ok = {}
    for r in rows:
        m = SCRIPT.match(r["path"])
        if m and 200 <= r["status"] < 300 and m[1] not in MT_SCRIPTS:
            first_ok.setdefault(m[0], r)
    # Every reached wizard request can start the chain, not only the first one per IP.
    starts = [r for r in rows if WIZARD.search(r["path"]) and not is_admin(r["ip"])
              and r["status"] not in NOT_REACHED]
    for path, r in first_ok.items():
        before = [s for s in starts if timedelta(0) <= r["ts"] - s["ts"] <= CHAIN_WINDOW]
        if before:
            yield {"rule": "MT-03", "severity": "critical", "technique": "T1505.003", "src_ip": r["ip"],
                   "ts": r["ts"], "path": path, "wizard_ip": before[-1]["ip"], "wizard_ts": before[-1]["ts"]}


def run(rows):
    rows = sorted(rows, key=lambda r: r["ts"])
    return [*wizard_hits(rows), *list_oracles(rows), *new_scripts(rows)]


def load(paths):
    rows, skipped = [], 0
    for p in paths:
        with open(p, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                row = parse(line)
                if row:
                    rows.append(row)
                elif line.strip():
                    skipped += 1
    if skipped:
        print(f"skipped {skipped} lines that are not combined log format", file=sys.stderr)
    return rows


if __name__ == "__main__":
    for f in run(load(sys.argv[1:] or [Path(__file__).parent / "access.log"])):
        print(json.dumps(f, default=str))
