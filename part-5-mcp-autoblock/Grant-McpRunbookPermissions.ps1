<#
.SYNOPSIS
    [*] Grants the MCP-ServerAutoBlock runbook's managed identity the two API permissions it needs.

.DESCRIPTION
    One-off setup script, run interactively by an administrator. Finds the system-assigned
    managed identity of an Azure Automation account by name and assigns:

      Microsoft Graph       ThreatHunting.Read.All   (advanced hunting via runHuntingQuery)
      WindowsDefenderATP    Ti.ReadWrite.All         (read and create MDE indicators)

    Idempotent: roles already assigned are reported and skipped. No tenant-specific IDs are
    hard-coded - the managed identity is looked up by the Automation account name, and the
    APIs by their published application ID or display name, which are the same in every tenant.

.PARAMETER TenantId
    Tenant to sign in to - a tenant GUID or a domain such as contoso.onmicrosoft.com.
    Prompted for if not given.

.PARAMETER AutomationAccountName
    Name of the Automation account. Its system-assigned managed identity has the same name.
    Prompted for if not given.

.EXAMPLE
    .\Grant-McpRunbookPermissions.ps1
    Prompts for the tenant and the Automation account name.

.EXAMPLE
    .\Grant-McpRunbookPermissions.ps1 -TenantId contoso.onmicrosoft.com -AutomationAccountName aa-mcp-indicators

.NOTES
    Author:   Sean O'Farrell
    Website:  https://cloud-secure.ai/
    Version:  1.1.0
    Created:  October 2026

    Requires: Microsoft.Graph.Authentication and Microsoft.Graph.Applications modules
              (Install-Module Microsoft.Graph -Scope CurrentUser)
    Run as:   Global Administrator or Privileged Role Administrator
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)] [string]$TenantId,
    [Parameter(Mandatory = $false)] [string]$AutomationAccountName
)

$ErrorActionPreference = 'Stop'

$required = @(
    @{ ApiFilter = "appId eq '00000003-0000-0000-c000-000000000000'"; Role = 'ThreatHunting.Read.All' }   # Microsoft Graph
    @{ ApiFilter = "displayName eq 'WindowsDefenderATP'";             Role = 'Ti.ReadWrite.All' }         # Defender for Endpoint API
)

$summary = [ordered]@{ Granted = 0; AlreadyAssigned = 0; Failed = 0 }

try {
    while ([string]::IsNullOrWhiteSpace($TenantId)) {
        $TenantId = (Read-Host '[*] Tenant ID or domain (for example contoso.onmicrosoft.com)').Trim()
    }
    while ([string]::IsNullOrWhiteSpace($AutomationAccountName)) {
        $AutomationAccountName = (Read-Host '[*] Automation account name').Trim()
    }

    Write-Host '[*] Connecting to Microsoft Graph...'
    Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
    Connect-MgGraph -TenantId $TenantId -Scopes 'Application.Read.All', 'AppRoleAssignment.ReadWrite.All' -NoWelcome
    $ctx = Get-MgContext
    Write-Host "[OK] Signed in as $($ctx.Account) to tenant $($ctx.TenantId)"

    $mi = @(Get-MgServicePrincipal -Filter "displayName eq '$AutomationAccountName' and servicePrincipalType eq 'ManagedIdentity'")
    if ($mi.Count -eq 0) {
        throw "No managed identity named '$AutomationAccountName'. Check the Automation account name and that Identity > System assigned is On."
    }
    if ($mi.Count -gt 1) {
        throw "More than one managed identity named '$AutomationAccountName' - rename one so the lookup is unambiguous."
    }
    $mi = $mi[0]
    Write-Host "[*] Managed identity: $($mi.DisplayName)"

    $existing = @(Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $mi.Id -All)

    foreach ($r in $required) {
        $api = @(Get-MgServicePrincipal -Filter $r.ApiFilter)[0]
        if (-not $api) { Write-Warning "[!]  API not found in tenant ($($r.ApiFilter))"; $summary.Failed++; continue }

        $role = $api.AppRoles | Where-Object { $_.Value -eq $r.Role -and $_.AllowedMemberTypes -contains 'Application' }
        if (-not $role) { Write-Warning "[!]  $($r.Role) not found on $($api.DisplayName)"; $summary.Failed++; continue }

        if ($existing | Where-Object { $_.ResourceId -eq $api.Id -and $_.AppRoleId -eq $role.Id }) {
            Write-Host "[*]  $($r.Role) on $($api.DisplayName) - already assigned"
            $summary.AlreadyAssigned++
            continue
        }

        if ($PSCmdlet.ShouldProcess($mi.DisplayName, "Assign $($r.Role) on $($api.DisplayName)")) {
            New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $mi.Id `
                -PrincipalId $mi.Id -ResourceId $api.Id -AppRoleId $role.Id | Out-Null
            Write-Host "[OK] $($r.Role) on $($api.DisplayName) - granted"
            $summary.Granted++
        }
    }

    Write-Host ''
    Write-Host '[*] Current app roles on the managed identity'
    Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $mi.Id -All |
        Select-Object ResourceDisplayName,
            @{ n = 'Role'; e = { $id = $_.AppRoleId; ((Get-MgServicePrincipal -ServicePrincipalId $_.ResourceId).AppRoles | Where-Object Id -eq $id).Value } } |
        Format-Table -AutoSize | Out-Host

    Write-Host "[*] Granted: $($summary.Granted) | Already assigned: $($summary.AlreadyAssigned) | Failed: $($summary.Failed)"
    if ($summary.Failed -gt 0) { throw 'One or more roles could not be assigned - see warnings above.' }
}
catch {
    Write-Error "[X] $($_.Exception.Message)"
    throw
}
