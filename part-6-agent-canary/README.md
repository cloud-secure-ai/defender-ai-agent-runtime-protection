# Part 6 - When the agent works for the attacker

Companion to Part 6 of the series.

| File | Purpose |
|---|---|
| `New-AgentCanary.ps1` | Plants decoy `.env` / config files with clearly fake, traceable values in the places a hijacked local agent looks for secrets, and writes a manifest of the canary paths. Supply your own monitored honeytoken with `-HoneytokenValue` for a true alert on use. |
| `Find-AgentCanaryAccess.kql` | Two hunting queries: (A) an agent CLI launched by an unattended parent such as a package manager or shell, and (B) a canary file read correlated with an agent process in the same session. |

The canary never contains real credentials. The queries are starting points - tune paths and thresholds before promoting them to custom detections. Remove the canary files when testing is finished.
