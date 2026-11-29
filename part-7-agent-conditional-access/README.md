# Part 7 - From Defender detection to a Conditional Access block

Companion to Part 7 of the series.

| File | Purpose |
|---|---|
| `Detect-UnapprovedLocalAgent.kql` | Scheduled custom detection on `AgentsInfo`. Alerts when Defender discovers a local AI agent that is not on the approved list. Edit `ApprovedAgents` to suit. |
| `Detect-AgentCliLaunch-NRT.kql` | Near-real-time custom detection on `DeviceProcessEvents`. npm-installed agent CLIs run as `node.exe`, so it matches the package in the command line. |
| `Detect-AgentCliLaunch-NRT.README.txt` | Notes for the NRT rule - NRT rules cannot contain comments. |

## How it is used in the post

1. The NRT rule fires when an unapproved agent CLI starts.
2. Its **Mark user as compromised** response action sets the user's Entra risk to High. The action needs `InitiatingProcessAccountObjectId` mapped to User > AadUserId.
3. A Conditional Access policy blocks access when user risk is High.

Marking a user compromised blocks them everywhere, not just the agent. Scope it carefully, exclude admins and start in Report-only.
