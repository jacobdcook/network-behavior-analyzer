# Movable Type CVE-2026-125615 and CVE-2026-144980: access log hunt

CISA added both CVEs to KEV on 2026-12-23. Six Apart reports attacks on both.

- **CVE-2026-125615:** OS command injection in the setup script `mt-wizard.cgi`, no login needed.
  Fixed in 9.3.2, 9.0.12 and 8.8.8. Six Apart recommends deleting the script after installation.
- **CVE-2026-144980:** Data API list endpoints reveal hidden information (CWE-203, observable
  discrepancy). Fixed in 9.3.3, 9.0.13 and 8.8.9, so the 125615 fix alone is not enough.

| Rule | Logic | Severity | ATT&CK |
|------|-------|----------|--------|
| MT-01 | Request to `mt-wizard.cgi` from outside the admin networks | high if the server ran it, low if blocked or missing | T1190 |
| MT-02 | One IP sends 20+ different queries to one list endpoint in 10 minutes | high if the two most common answers (status + size) make up 80%+, low if all answers are the same, else medium | T1190 |
| MT-03 | A script path answers 2xx for the first time within 24h after an MT-01 high | critical | T1505.003 |

```bash
python3 movabletype/detect_movabletype.py                     # synthetic sample
python3 movabletype/detect_movabletype.py /path/to/access.log
venv/bin/python -m pytest tests/test_movabletype.py -q
```

## What is known and what is assumed

Six Apart tells admins to check access logs for suspicious requests to `mt-wizard.cgi` and
`mt-data-api.cgi`. It publishes no IOCs, request details or post-exploitation activity.

- MT-01 follows that guidance directly.
- MT-02 is inferred from the weakness class. The real endpoint and parameters are not public, so
  `filter=` in the sample is a placeholder.
- MT-03 uses the 2021 pattern: attackers on CVE-2021-20837 (`mt-xmlrpc.cgi`) put PHP files in
  public folders. Nobody has confirmed the same for 2026.

`access.log` is synthetic, in combined log format, with RFC 5737 and RFC 1918 addresses.

## Tune before use

- `ADMIN_NETS`: the networks that install and manage Movable Type.
- Script names: `mt-config.cgi` can rename `mt-data-api.cgi`. Match your configured name.

## Gaps

- Access logs do not hold POST bodies, so MT-01 cannot show the injected command.
- MT-02 misses slow queries and queries spread over many IPs. A test records the slow case.
- MT-03 misses payloads that write no web script, and it needs log history from before the attack.
  Without history, every script looks new.
- CVE-2026-139968 (code injection, fixed in the same release as 144980, also attacked) has no
  rule here. It can arrive through `mt.cgi` or `mt-data-api.cgi`.
- Behind a proxy, log the real client IP first.

References: [Six Apart, Dec 1](https://www.sixapart.jp/movabletype/news/2026/12/01-1100.html),
[Six Apart, Dec 22](https://www.sixapart.jp/movabletype/news/2026/12/22-1100.html),
[JVN73624238](https://jvn.jp/en/jp/JVN73624238/), [JVN87281170](https://jvn.jp/jp/JVN87281170/),
[Japan police notice on the 2021 attacks](https://www.npa.go.jp/bureau/cyber/koho/detect/20211217.html)
