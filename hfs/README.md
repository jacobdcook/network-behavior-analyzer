# Rejetto HFS CVE-2026-61500: forged admin cookie to firewall-manager relay

CISA added CVE-2026-61500 (Rejetto HTTP File Server 3.0.0 to 3.2.0, weak PRNG behind the
session-cookie signing key) to KEV on 2026-11-30. Public reporting describes attackers forging an
admin cookie, storing tooling and stolen data on the HFS box, and using it as a relay to reach
Check Point management servers. Fixed in HFS 3.2.1.

All data in `events.json` is synthetic (RFC 5737 / RFC 1918 addresses).

| Rule | Logic | ATT&CK |
|------|-------|--------|
| HFS-01 | 200 on an admin API path with a cookie, no successful `/~/api/login*` from that IP first | T1606.001 |
| HFS-02 | 5+ successful PUT/POST to `/uploads/` from a non-RFC1918 IP | T1074.002 |
| HFS-03 | HFS host opens a flow to Check Point mgmt ports 18190/18191/18264/19009 | T1090.001 |
| CHAIN | HFS-01 then HFS-03 for the same server within 24h | critical |

```bash
python3 hfs/detect_hfs.py
venv/bin/python -m pytest tests/test_hfs_relay.py -q
```

Gaps: a login that came before the log window looks like a forged cookie (seed the login set
from older logs); an attacker who uploads 4 files or relays over 443 slips past HFS-02/HFS-03.
