# MCP-ServerAutoBlock

An Azure Automation runbook that finds new remote endpoints used by AI agents - such as remote MCP servers - and blocks them with Microsoft Defender for Endpoint domain indicators. Approved servers are permitted with an **Allow** indicator in Defender.

Companion script for [Microsoft Defender AI agent runtime protection, part 5](https://cloud-secure.ai/) on cloud-secure.ai.

## What it does

Every hour, using the Automation account's system-assigned managed identity:

1. **Hunts** - runs an advanced hunting query through Microsoft Graph (`runHuntingQuery`) for domains that AI agent processes connected to in the lookback window.
2. **Compares** - drops the agents' own service domains (the never-block list), any domain with an **Allow** indicator (sanctioned) and any domain that already has an indicator.
3. **Blocks and alerts** - creates a `DomainName` indicator with action **Block** and alert generation for every domain left. Network protection then enforces it on every onboarded device.

No Sentinel, no app registration, no secrets and no extra modules. Tokens come from the Automation managed identity endpoint.

## Requirements

| Requirement | Detail |
|---|---|
| Defender for Endpoint | Devices onboarded, network protection in **block** mode, custom network indicators enabled |
| Azure Automation | Account with a **system-assigned** managed identity |
| PowerShell runtime | 7.2 or later (tested on 7.2 and the 7.6 preview Runtime environment) |
| API permissions on the managed identity | Microsoft Graph `ThreatHunting.Read.All` and WindowsDefenderATP `Ti.ReadWrite.All` - use [Grant-McpRunbookPermissions](../Grant-McpRunbookPermissions/README.md) |

## Install

1. In the Automation account, go to **Process Automation** > **Runbooks** > **Create**.
   - Name: `MCP-ServerAutoBlock`
   - Runbook type: **PowerShell**
   - Runtime environment: PowerShell 7.2 or later
2. **Edit** > **Edit in portal**, paste the contents of `MCP-ServerAutoBlock.ps1` and **Save**.
3. Open the **Test pane**, set **DryRun** to **True** and **LookbackHours** to **24**, then **Start**. Check the four [OK] pre-flight lines and the results table.
4. **Publish**.
5. Schedule it hourly with [New-McpRunbookSchedule](../New-McpRunbookSchedule/README.md).

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `DryRun` | `False` | `True` runs the hunt and comparison and reports what it would create, without creating anything. |
| `LookbackHours` | `2` | Hunting window. Two hours overlaps the hourly schedule so nothing is missed. |
| `MaxNewIndicators` | `20` | Safety cap on indicators created per run. |
| `IndicatorAction` | `Block` | `Block` for default-deny, or `Audit` to log and alert only while tuning. |

## Optional Automation variables

Each is a comma-separated **String** variable (**Shared Resources** > **Variables**) and replaces the built-in default when present.

| Variable | Purpose |
|---|---|
| `MCP-AgentProcesses` | Process names treated as AI agents. Default: `claude.exe, copilot.exe, code.exe, cursor.exe, gemini.exe` |
| `MCP-NodeAgentMarkers` | Command-line markers for agents that run under `node.exe`. Default: `claude, copilot, gemini` |
| `MCP-NeverBlockDomains` | Agent service domains that must never be blocked (suffix match). Replaces the whole default list - copy it from the script before changing it. |
| `MCP-SanctionedDomains` | Extra approved MCP servers (suffix match), for bulk lists. Allow indicators are the primary way to approve. |

## Permitting an MCP server

In the Defender portal, go to **Settings** > **Endpoints** > **Indicators** > **URLs/Domains**.

- **Already blocked:** open the **AI agent endpoint (auto, Block): ...** indicator, change **Action** to **Allow** and **Save**.
- **Approving in advance:** **Add item**, enter the **bare domain** (for example `mcp.example.com`, not a URL), set **Action** to **Allow**.

Every later run reports the domain as **Sanctioned (Allow)** and leaves it alone.

> Don't delete a Block indicator to unblock a server - the next run sees the domain again and re-creates the block. Change the action instead.

## Limits

- **Detect, then block.** A brand-new server is reachable until it appears in advanced hunting and the next run blocks it - typically within one to two hours.
- **Domain only.** Network protection sees the domain, never the URL path, so the runbook cannot tell an MCP server from any other site an agent reaches. Keep the never-block list tuned and review the alerts.
- **Shared domains.** If an MCP server shares a host with the agent's own service, blocking one blocks the other. Such domains belong on the never-block list.
- **Electron hosts.** VS Code extension traffic is attributed to `code.exe`, not to the extension. The Claude desktop app's Electron helper processes are excluded; Claude Code (the CLI) is covered.

## Output

```
[*] Hunting: AI agent connections in the last 2 hour(s)
[*] 36 existing domain indicator(s) in the tenant (2 Allow = sanctioned)
[*] Results
Domain             Status              Processes
mcp.example.com    Created (Block)     claude.exe
docs.example.net   Sanctioned (Allow)  code.exe
[*] Summary  DomainsFound / NeverBlock / Sanctioned / AlreadyIndicated / Created / WouldCreate / SkippedByCap / Failed
```

## API references

- [Microsoft Graph `runHuntingQuery`](https://learn.microsoft.com/graph/api/security-security-runhuntingquery) - `ThreatHunting.Read.All`
- [Defender for Endpoint: Submit or update indicator](https://learn.microsoft.com/defender-endpoint/api/post-ti-indicator) - `Ti.ReadWrite.All`
- [Defender for Endpoint: List indicators](https://learn.microsoft.com/defender-endpoint/api/get-ti-indicators-collection)

The Defender for Endpoint advanced hunting API retires on 1 February 2027 (MC1220762), which is why hunting goes through Microsoft Graph.

## Author

Sean O'Farrell - [cloud-secure.ai](https://cloud-secure.ai/)
