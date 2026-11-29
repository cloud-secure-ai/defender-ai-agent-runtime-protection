# Part 5 - Block unapproved remote MCP servers automatically

Companion to [Part 5](https://cloud-secure.ai/2026/10/26/defender-ai-agent-runtime-protection-part-5/) of the series.

| Script | Purpose |
|---|---|
| `MCP-ServerAutoBlock_Automation.ps1` | The runbook. Hunts for remote endpoints used by AI agents and creates Defender for Endpoint indicators to block unapproved ones. Approved MCP servers are kept as Allow indicators. |
| `Grant-McpRunbookPermissions.ps1` | Grants the Automation account's managed identity the Defender API permissions it needs. |
| `New-McpRunbookSchedule.ps1` | Links the runbook to an hourly schedule. |
| `Invoke-McpAgentTest.ps1` | Generates agent MCP traffic on a test device to prove the block. |

Each script has a matching `.md` with prerequisites and examples. Run the runbook in dry-run mode first.
