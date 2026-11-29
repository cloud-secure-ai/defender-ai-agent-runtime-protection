# Grant-McpRunbookPermissions

Grants the managed identity of an Azure Automation account the two API permissions the [MCP-ServerAutoBlock](../MCP-ServerAutoBlock/README.md) runbook needs. App roles cannot be assigned to a managed identity in the Azure portal, so this is done with Microsoft Graph PowerShell.

Companion script for [Microsoft Defender AI agent runtime protection, part 5](https://cloud-secure.ai/) on cloud-secure.ai.

## Permissions granted

| API | App role | Used for |
|---|---|---|
| Microsoft Graph | `ThreatHunting.Read.All` | Advanced hunting through `runHuntingQuery` |
| WindowsDefenderATP | `Ti.ReadWrite.All` | Reading and creating Defender for Endpoint indicators |

No tenant-specific IDs are hard-coded. The managed identity is found by the Automation account name, Microsoft Graph by its published application ID (the same in every tenant) and WindowsDefenderATP by its display name.

## Requirements

- PowerShell 7 with the Microsoft Graph modules: `Install-Module Microsoft.Graph -Scope CurrentUser`
- Global Administrator or Privileged Role Administrator
- The Automation account already created, with **Identity** > **System assigned** set to **On**
- Defender for Endpoint onboarded in the tenant (the WindowsDefenderATP service principal only exists after onboarding)

## Run it

```powershell
.\Grant-McpRunbookPermissions.ps1
```

1. Enter the **tenant ID or domain** when prompted, for example `contoso.onmicrosoft.com`.
2. Enter the **Automation account name**, for example `aa-mcp-indicators`.
3. Sign in with your administrator account in the browser window. On Windows the sign-in window can open behind other windows.
4. Accept the consent prompt for `Application.Read.All` and `AppRoleAssignment.ReadWrite.All` if it appears.

Or pass the values directly:

```powershell
.\Grant-McpRunbookPermissions.ps1 -TenantId contoso.onmicrosoft.com -AutomationAccountName aa-mcp-indicators
```

`-WhatIf` shows what would be assigned without changing anything.

## Expected output

```
[OK] Signed in as admin@contoso.onmicrosoft.com to tenant <tenant-id>
[*] Managed identity: aa-mcp-indicators
[OK] ThreatHunting.Read.All on Microsoft Graph - granted
[OK] Ti.ReadWrite.All on WindowsDefenderATP - granted

ResourceDisplayName Role
------------------- ----
Microsoft Graph     ThreatHunting.Read.All
WindowsDefenderATP  Ti.ReadWrite.All
```

The script is idempotent: roles already assigned are reported as **already assigned** and skipped.

## After running

New role assignments can take 15-30 minutes to appear in the identity's tokens. The runbook's pre-flight check confirms both roles are present before it does anything else.

To check in the portal: **Entra admin centre** > **Enterprise applications** > set **Application type** to **Managed Identities** > open the account > **Permissions**.

## Author

Sean O'Farrell - [cloud-secure.ai](https://cloud-secure.ai/)
