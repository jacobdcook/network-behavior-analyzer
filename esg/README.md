# Barracuda ESG CVE-2026-151754: command injection through the mail log

CISA added CVE-2026-151754 (Barracuda Email Security Gateway, CVSS 4.0 9.2) to KEV on 2026-12-17.
Crafted mail metadata lands in the appliance's mail log. An unauthenticated web endpoint processes
that entry and runs it as an OS command. Barracuda reports root access, persistent files and
removed log entries on a limited number of appliances. Fixed in firmware 9.4.0.033; patch
BNSF-40690 covers 9.2.x to 9.4.x.

The attacker can edit logs on the box, so every rule uses data collected off the box.

| Rule | Logic | ATT&CK |
|------|-------|--------|
| ESG-01 | Shell syntax in sender, recipient, HELO or subject | T1190 |
| ESG-02 | Allowed admin UI connection from outside the admin networks | T1190 |
| ESG-03 | Line is in the off-box syslog copy but gone from the appliance | T1070 |
| ESG-04 | Appliance connects out on a non-mail port to a host not on the allowlist | T1071 |
| CHAIN | ESG-01 or ESG-02, then ESG-03 or ESG-04 on the same appliance within 24h | critical |

```bash
python3 esg/detect_esg.py
venv/bin/python -m pytest tests/test_esg_mail_log.py -q
```

All data in `events.json` is synthetic (RFC 5737 / RFC 1918 addresses). The field names are
stand-ins, not Barracuda's log format. The public advisories do not name the endpoint or the
metadata field, so ESG-01 checks four likely fields.

Response on CHAIN: isolate the appliance, keep the off-box logs, and contact Barracuda Support.
Patching does not remove files an attacker already installed.

Gaps: ESG-01 misses encoded or unusual shell syntax. ESG-02 misses an attacker who relays through
a trusted network. ESG-03 needs off-box syslog, and reads deletion of only the oldest lines as
log rotation. ESG-04 misses command traffic on ports 25, 53 or 123.

References: [Barracuda advisory, includes vendor IOCs](https://trust.barracuda.com/security/cve-2026-151754),
[Mandiant MNDT-2026-0059](https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0059.md)
