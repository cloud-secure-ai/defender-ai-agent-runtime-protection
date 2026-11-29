# New-McpRunbookSchedule

Creates an hourly schedule in Azure Automation and links it to the [MCP-ServerAutoBlock](../MCP-ServerAutoBlock/README.md) runbook with the parameters it should run with.

Companion script for [Microsoft Defender AI agent runtime protection, part 5](https://cloud-secure.ai/) on cloud-secure.ai.

## What it does

1. Prompts for the tenant and signs you in to Azure.
2. Finds the Automation account that holds the `MCP-ServerAutoBlock` runbook and checks the runbook is published.
3. Creates a recurring schedule, **every hour**, starting at the next full hour (at least 10 minutes away).
4. Links the schedule to the runbook with:

| Runbook parameter | Value |
|---|---|
| `DryRun` | `False` |
| `LookbackHours` | `2` |
| `MaxNewIndicators` | `20` |
| `IndicatorAction` | `Block` |

Safe to re-run: an existing schedule is reused, and an existing link is replaced so changed parameters take effect. One hour is the most frequent a schedule can run in Azure Automation.

## Requirements

- PowerShell 7 with the Az modules: `Install-Module Az -Scope CurrentUser`
- Automation Contributor (or Contributor) on the Automation account
- The runbook **published** - scheduled runs always use the published version

## Run it

```powershell
.\New-McpRunbookSchedule.ps1
```

1. Enter the **tenant ID or domain** when prompted, for example `contoso.onmicrosoft.com`.
2. Sign in with your Azure account in the browser window.
3. **Choose the subscription.** If your account can see more than one subscription, a numbered list appears. Type the **number** shown next to the subscription that holds the Automation account - for example `1` or `10` - and press **Enter**.
4. **Choose the Automation account** if asked. The script finds every Automation account in that subscription with a runbook called `MCP-ServerAutoBlock`. If there is more than one, it lists them with numbers - type the number of the right one and press **Enter**.

The script then creates the schedule, links it and prints the result.

## Options

All parameters are optional overrides.

| Parameter | Default | Description |
|---|---|---|
| `-TenantId` | prompted | Tenant GUID or domain |
| `-SubscriptionId` | chosen at sign-in | Subscription holding the Automation account |
| `-ResourceGroupName` / `-AutomationAccountName` | found automatically | Skip the search |
| `-RunbookName` | `MCP-ServerAutoBlock` | Runbook to schedule |
| `-ScheduleName` | `MCP-ServerAutoBlock-Hourly` | Letters, numbers, hyphens and underscores only |
| `-TimeZone` | this computer's time zone | Daylight saving is handled automatically |
| `-IndicatorAction` | `Block` | `Audit` to log and alert only while tuning |
| `-LookbackHours` | `2` | Passed to the runbook |
| `-MaxNewIndicators` | `20` | Passed to the runbook |

Examples:

```powershell
# Preview without changing anything
.\New-McpRunbookSchedule.ps1 -WhatIf

# Schedule in Audit mode for a tuning period
.\New-McpRunbookSchedule.ps1 -IndicatorAction Audit
```

## Check the result

**Automation account** > **Runbooks** > **MCP-ServerAutoBlock** > **Schedules** shows `MCP-ServerAutoBlock-Hourly` with its next run time and status **On**. Each run appears under **Jobs**.

## Author

Sean O'Farrell - [cloud-secure.ai](https://cloud-secure.ai/)
