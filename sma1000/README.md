# SonicWall SMA1000 CVE-2026-152654: management API without a login

CISA added this CVE to KEV on 2026-12-28 (federal due date 12-31). It is an authentication bypass
through an alternate path (CWE-288) in the management console REST API, firmware 12.4.x. An
attacker who reaches the management interface can read the configuration and change security
settings. If SSH is reachable, the attacker may take control of the operating system.

The CVE record lists 12.4.3-03670 (platform-hotfix) and older as affected. Secondary sources give
12.4.3-04052 as the fix. Confirm the fixed build in SonicWall's advisory.

| Rule | Logic | Severity | ATT&CK |
|------|-------|----------|--------|
| SMA-01 | Successful API request, no admin login from that IP in the 8h before it | high outside the admin networks, medium inside | T1190 |
| SMA-02 | SSH settings (on/off, allowed hosts, keys) wider than the approved baseline | high | T1098.004 for keys, T1021.004 for access |
| SMA-03 | SSH login from outside the admin networks, or with an unapproved key | high | T1021.004 |
| SMA-04 | Domain logon from the appliance IP with an unexpected workstation name | high | T1078.002 |
| CHAIN | SMA-01, then any other rule on the same appliance within 24h | critical | |

```bash
python3 sma1000/detect_sma1000.py                 # synthetic sample
python3 sma1000/detect_sma1000.py /path/to/events.json
venv/bin/python -m pytest tests/test_sma1000.py -q
```

## Where the data comes from

SonicWall's knowledge base says management audit logs are not in the syslog feed, by design. They
stay in the console and on the appliance. A SIEM fed only by syslog can miss SMA-01, so:

- `login`, `api`: pull the management logs from the appliance on a schedule.
- `config`: read the SSH settings on a schedule and compare them with an approved copy kept elsewhere.
- `ssh`: appliance SSH log. A firewall log shows the connection, but not the key.
- `logon`: event 4624 type 3 on the domain controllers. This one never touches the appliance.

`events.json` is synthetic and normalized. The field names are this lab's, not SonicWall's, so you
need a small parser for real logs.

## What is known and what is assumed

- SMA-01 to 03 follow the hunt items that secondary sources attribute to SonicWall: API calls from
  outside the admin networks with no admin login, SSH rule edits, unknown SSH keys, odd root logins.
- SMA-04 comes from Rapid7's report on the July 2026 SMA1000 attacks (CVE-2026-15409 and 15410),
  where attackers logged on to domain controllers from the appliance IP with workstation names such
  as `KALI`. Nobody has published post-exploitation details for CVE-2026-152654.
- No attacker IPs, API paths or file hashes are public for CVE-2026-152654.

## Gaps

- SMA-01 joins on IP. An attacker behind the same IP as a logged-in admin is missed (a test records
  this). Join on session ID if your logs have one.
- SMA-02 sees only what is present at read time. A key added and removed between two reads is missed.
- An attacker with root can edit the logs on the box.
- SMA-04 misses an attacker who copies the expected workstation name.

References: [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-152654),
[SonicWall SNWLID-2026-0024](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024),
[SonicWall KB on audit logs and syslog](https://www.sonicwall.com/support/knowledge-base/unable-to-see-management-audit-logs-on-remote-syslog-server/kA1VN0000000K1x0AE),
[Brandefense summary](https://brandefense.io/knowledge-hub/vulnerabilities/cve-2026-152654/),
[Rapid7 on the July attacks](https://www.rapid7.com/blog/post/etr-rapid7-mdr-team-discovers-new-sonicwall-sma1000-zero-days-being-actively-exploited-cve-2026-15409-cve-2026-15410/)
