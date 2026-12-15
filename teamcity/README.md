# TeamCity CVE-2026-136858: build-agent impersonation

CISA added CVE-2026-136858 (JetBrains TeamCity On-Premises, CVSS 9.1) to KEV on 2026-12-10.
JetBrains disclosed it on 2026-12-02. An unauthenticated caller who can reach the server and
knows a valid agent ID can register as that existing agent. Agent IDs usually count up from 1,
so they are easy to guess. A hijacked agent receives build parameters, secure values and source.
Fixed in 2026.1.7, 2026.2.3 and 2026.3. TeamCity Cloud is not affected.

All data in `events.json` is synthetic (RFC 5737 / RFC 1918 addresses). Only the fragment
`of the existing agent, but different authorization token` comes from public reporting on
`teamcity-server.log`. The rest of each log line is a stand-in.

| Rule | Logic | ATT&CK |
|------|-------|--------|
| TC-01 | `teamcity-server.log` line with a different, non-empty authorization token for an existing agent | T1078 |
| TC-02 | One non-RFC1918 IP hits `/app/agents*` for 5+ distinct agent IDs within 10 min | T1595 |
| TC-03 | Agent session from an IP that is not in that agent's inventory | T1078 |
| CHAIN | TC-01 or TC-03 on an agent, then a build with secure params on it within 24h | critical |

```bash
python3 teamcity/detect_teamcity.py
venv/bin/python -m pytest tests/test_teamcity_agent.py -q
```

Response on CHAIN: rotate every secure parameter the listed builds used, then check the
artifacts those builds produced.

Gaps: TC-01 ignores empty tokens (reinstall noise), so it misses an attacker who sends an empty
token. TC-02 misses a guess of 4 or fewer IDs, or a slow scan. TC-03 needs an up-to-date agent
inventory; cloud agents with dynamic IPs need a subnet list instead.
