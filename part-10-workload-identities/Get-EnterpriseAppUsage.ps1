<#
.SYNOPSIS
    Reports how many enterprise applications (service principals) in a Microsoft Entra tenant
    are actually in use, and which of them Conditional Access for workload identities can protect.

.DESCRIPTION
    Read-only. Lists every service principal of type Application, joins it to the service principal
    sign-in activity report, and classifies each one:

      Usage
        Active      - last sign-in activity within -InactiveDays
        Inactive    - last sign-in activity older than -InactiveDays
        No activity - no sign-in activity recorded

      Ownership
        Microsoft             - first-party Microsoft application
        This tenant           - app registered in this tenant (single tenant or multitenant you publish)
        Third party / partner - app owned by another organisation (SaaS and partner apps)

    Conditional Access for workload identities only applies to single-tenant service principals
    registered in your own tenant. Microsoft apps, third-party SaaS and multitenant apps, and
    managed identities are out of scope. The CAEligible column is a guide: it marks apps owned by
    this tenant whose app registration sign-in audience is single tenant.

    Outputs a CSV of every app and prints a summary.

.PARAMETER InactiveDays
    Days without sign-in activity before an app counts as inactive. Default 90.

.PARAMETER OutputPath
    Folder for the CSV report. Default: the current folder.

.PARAMETER IncludeMicrosoftApps
    Include Microsoft first-party apps in the summary counts. They are always in the CSV.

.NOTES
    Requires the Microsoft.Graph.Authentication module (Install-Module Microsoft.Graph.Authentication).
    Permissions (delegated): Application.Read.All, AuditLog.Read.All.
    Roles: Reports Reader, Security Reader or Security Administrator to read sign-in activity.
    Uses the beta endpoint reports/servicePrincipalSignInActivities, which Microsoft documents as preview.
    Its last activity can include partial sign-ins, so treat "Active" as "seen", not proof of a successful sign-in.
    Works in Windows PowerShell 5.1 and PowerShell 7.

    Source: https://github.com/cloud-secure-ai/defender-ai-agent-runtime-protection
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$InactiveDays = 90,
    [string]$OutputPath = (Get-Location).Path,
    [switch]$IncludeMicrosoftApps
)

$ErrorActionPreference = 'Stop'

# Microsoft first-party application owner tenants
$MicrosoftTenants = @(
    'f8cdef31-a31e-4b4a-93e4-5f571e91255a',  # Microsoft Services
    '72f988bf-86f1-41af-91ab-2d7cd011db47'   # Microsoft
)

function Get-GraphPaged {
    param([string]$Uri)
    $results = New-Object System.Collections.Generic.List[object]
    $next = $Uri
    while ($next) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject
        if ($page.value) { foreach ($item in $page.value) { $results.Add($item) } }
        $next = $page.'@odata.nextLink'
    }
    return $results
}

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    throw 'Install the Microsoft.Graph.Authentication module first: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
}

$context = Get-MgContext
if (-not $context) {
    Connect-MgGraph -Scopes 'Application.Read.All', 'AuditLog.Read.All' -NoWelcome
    $context = Get-MgContext
}
$tenantId = $context.TenantId
Write-Host ('Tenant: ' + $tenantId)

Write-Host 'Reading service principals...'
$spUri = 'https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,appId,displayName,appOwnerOrganizationId,accountEnabled,servicePrincipalType,tags&$top=999'
$servicePrincipals = Get-GraphPaged -Uri $spUri | Where-Object { $_.servicePrincipalType -eq 'Application' }

Write-Host 'Reading app registrations in this tenant...'
$appUri = 'https://graph.microsoft.com/v1.0/applications?$select=appId,signInAudience&$top=999'
$apps = @{}
foreach ($a in (Get-GraphPaged -Uri $appUri)) { $apps[$a.appId] = $a.signInAudience }

Write-Host 'Reading service principal sign-in activity (beta)...'
$activity = @{}
foreach ($s in (Get-GraphPaged -Uri 'https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities')) {
    $activity[$s.appId] = $s
}

$cutoff = (Get-Date).ToUniversalTime().AddDays(-$InactiveDays)
$report = foreach ($sp in $servicePrincipals) {
    $owner = [string]$sp.appOwnerOrganizationId
    if ($MicrosoftTenants -contains $owner) { $ownership = 'Microsoft' }
    elseif ($owner -eq $tenantId) { $ownership = 'This tenant' }
    else { $ownership = 'Third party / partner' }

    $last = $null
    $a = $activity[$sp.appId]
    if ($a -and $a.lastSignInActivity -and $a.lastSignInActivity.lastSignInDateTime) {
        $last = [datetime]$a.lastSignInActivity.lastSignInDateTime
    }
    if (-not $last) { $usage = 'No activity' }
    elseif ($last.ToUniversalTime() -ge $cutoff) { $usage = 'Active' }
    else { $usage = 'Inactive' }

    $audience = $null
    if ($apps.ContainsKey($sp.appId)) { $audience = $apps[$sp.appId] }
    $caEligible = ($ownership -eq 'This tenant' -and $audience -eq 'AzureADMyOrg')

    $lastText = ''
    if ($last) { $lastText = $last.ToUniversalTime().ToString('yyyy-MM-dd HH:mm') }

    [pscustomobject]@{
        DisplayName      = $sp.displayName
        AppId            = $sp.appId
        ObjectId         = $sp.id
        Ownership        = $ownership
        SignInAudience   = $audience
        Enabled          = $sp.accountEnabled
        Usage            = $usage
        LastActivityUtc  = $lastText
        CAEligible       = $caEligible
        EnterpriseAppTag = [bool]($sp.tags -contains 'WindowsAzureActiveDirectoryIntegratedApp')
    }
}

if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath | Out-Null }
$file = Join-Path $OutputPath ('EnterpriseAppUsage-' + (Get-Date -Format 'yyyyMMdd-HHmm') + '.csv')
$report | Sort-Object Ownership, Usage, DisplayName | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8

$scope = $report
if (-not $IncludeMicrosoftApps) { $scope = $report | Where-Object { $_.Ownership -ne 'Microsoft' } }
$total = @($scope).Count
$active = @($scope | Where-Object Usage -eq 'Active').Count
$inactive = @($scope | Where-Object Usage -eq 'Inactive').Count
$none = @($scope | Where-Object Usage -eq 'No activity').Count
$eligible = @($scope | Where-Object CAEligible).Count
$thirdParty = @($scope | Where-Object Ownership -eq 'Third party / partner').Count
$pct = 0
if ($total) { $pct = [math]::Round(100 * $active / $total, 1) }

Write-Host ''
Write-Host ('Enterprise application usage (last ' + $InactiveDays + ' days)') -ForegroundColor Cyan
if (-not $IncludeMicrosoftApps) { Write-Host 'Microsoft first-party apps excluded from the counts (use -IncludeMicrosoftApps).' }
Write-Host ('  Total apps:                     ' + $total)
Write-Host ('  Active:                         ' + $active + ' (' + $pct + '%)')
Write-Host ('  Inactive:                       ' + $inactive)
Write-Host ('  No sign-in activity:            ' + $none)
Write-Host ('  Third party / partner apps:     ' + $thirdParty + '  (out of scope for Conditional Access for workload identities)')
Write-Host ('  Conditional Access eligible:    ' + $eligible + '  (single-tenant apps registered here)')
Write-Host ''
Write-Host ('Report: ' + $file)
