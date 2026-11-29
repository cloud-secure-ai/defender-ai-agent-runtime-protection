<#
.SYNOPSIS
    [*] MCP-ServerAutoBlock - finds new remote endpoints used by AI agents and creates
    Microsoft Defender for Endpoint domain indicators for them (Azure Automation).

.DESCRIPTION
    Runs hourly in Azure Automation using the account's system-assigned managed identity.

      1. Runs an advanced hunting query through Microsoft Graph (runHuntingQuery) for
         outbound connections made by AI agent processes in the lookback window.
      2. Removes domains on the never-block list (the agents' own service domains) and any
         domain that already has an indicator. Approval lives in Defender: an Allow
         indicator on a domain marks that MCP server as sanctioned, and the runbook leaves
         it alone. The MCP-SanctionedDomains variable is an optional extra for bulk lists.
      3. Creates a DomainName indicator for each domain left, with an alert:
           Block (default) - default-deny: anything new is blocked until someone allows it.
           Audit           - log and alert only, for tuning the never-block list first.

    To permit an MCP server, change its indicator's action to Allow in Defender
    (Settings > Endpoints > Indicators > URLs/Domains). Don't delete the Block indicator -
    the next run would see the domain again and re-create it.

    Detection-based, so it is not a pre-emptive allow-list: a brand-new MCP server can be
    reached until the next run after its first connection appears in advanced hunting.

    No Sentinel dependency and no modules beyond the default PowerShell 7 runtime. Tokens come
    straight from the Automation managed identity endpoint, so Invoke-RestMethod returns
    PSCustomObjects throughout.

.PARAMETER DryRun
    True = run the hunt and comparison and report what would be created, without
    creating any indicators. A [bool] rather than a [switch] so the Azure portal shows
    it as a True/False choice when starting the runbook.

.PARAMETER LookbackHours
    Hunting window in hours. Default 2, which overlaps the hourly schedule so nothing is
    missed between runs. Existing indicators make the overlap harmless.

.PARAMETER MaxNewIndicators
    Safety cap on indicators created per run. Default 20.

.PARAMETER IndicatorAction
    Block (default) or Audit - the action given to indicators the runbook creates.
    The runbook cannot tell an MCP server from any other site an agent reaches (network
    protection only sees the domain, not the /mcp path), so in Block mode keep the
    never-block list tuned and review the alerts. Use Audit while tuning.

.NOTES
    Author:   Sean O'Farrell
    Website:  https://cloud-secure.ai/
    Version:  1.3.0
    Created:  October 2026
    Runbook:  MCP-ServerAutoBlock (PowerShell 7.2 or later - tested in Azure Automation on
              7.2 and 7.6 preview Runtime environments)

    Managed identity app roles:
      Microsoft Graph       ThreatHunting.Read.All   (POST /v1.0/security/runHuntingQuery)
      WindowsDefenderATP    Ti.ReadWrite.All         (GET/POST api.security.microsoft.com/api/indicators)

    Optional Automation variables (comma-separated strings - each overrides its default):
      MCP-AgentProcesses     Process names treated as AI agents
      MCP-NodeAgentMarkers   Command-line markers for agents that run under node.exe
      MCP-NeverBlockDomains  Agent service domains - never given an indicator (suffix match)
      MCP-SanctionedDomains  Approved MCP servers - never given an indicator (suffix match).
                             Optional: the primary way to approve a server is an Allow
                             indicator in Defender (Settings > Endpoints > Indicators).

    Limits (Learn): indicators API 100 calls/min and 1,500/hour; 15,000 active indicators
    per tenant. The MDE advanced hunting API retires on 1 February 2027 (MC1220762), which
    is why hunting goes through Microsoft Graph.
#>

param(
    [Parameter(Mandatory = $false)] [bool]$DryRun = $false,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 720)] [int]$LookbackHours = 2,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [int]$MaxNewIndicators = 20,
    [Parameter(Mandatory = $false)] [ValidateSet('Block', 'Audit')] [string]$IndicatorAction = 'Block'
)

#region -- Initialisation --------------------------------------------------------

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

$Script:Version     = '1.3.0'
$Script:RunbookName = 'MCP-ServerAutoBlock'
$Script:GraphApi    = 'https://graph.microsoft.com'
$Script:DefenderRes = 'https://api.securitycenter.microsoft.com'   # token resource (Learn)
$Script:DefenderApi = 'https://api.security.microsoft.com'         # API host (Learn)

# Lab defaults - tune per tenant or override with the Automation variables above.
$Script:DefaultAgentProcesses = @('claude.exe', 'copilot.exe', 'Code.exe', 'Cursor.exe', 'gemini.exe')
$Script:DefaultNodeMarkers    = @('claude', 'copilot', 'gemini')
$Script:DefaultNeverBlock     = @(
    # Agent services - blocking these breaks the agent itself
    'anthropic.com', 'claude.ai', 'claude.com', 'claudeusercontent.com',
    'githubcopilot.com', 'github.com', 'githubusercontent.com', 'githubassets.com', 'githubstatus.com',
    'googleapis.com', 'google.com', 'gstatic.com',
    'cursor.sh', 'cursor.com',
    # Agent and editor telemetry (seen in the lab hunt)
    'datadoghq.com', 'sentry.io', 'exp-tas.com',
    # Editor, package and platform services
    'visualstudio.com', 'vscode-cdn.net', 'vscode-unpkg.net', 'vsassets.io',
    'npmjs.org', 'npmjs.com', 'nodejs.org',
    'microsoft.com', 'microsoftonline.com', 'windows.net', 'azure.com', 'azure.net', 'live.com', 'office.com'
)
$Script:DefaultSanctioned     = @()

# Set by the data-gathering functions (see Write-Line)
$Script:Tokens   = $null
$Script:Rows     = @()
$Script:Existing = @{}   # domain -> indicator action

$Script:Counters = [ordered]@{
    DomainsFound      = 0
    NeverBlock        = 0
    Sanctioned        = 0
    AlreadyIndicated  = 0
    Created           = 0
    WouldCreate       = 0
    SkippedByCap      = 0
    Failed            = 0
}

#endregion

#region -- Helpers ---------------------------------------------------------------

function Write-Line {
    # Job output. Functions that log with this must not also return data - anything
    # written to the output stream inside a function becomes part of its return value.
    # Data-gathering functions below therefore set $Script: variables instead of returning.
    param([string]$Message = '')
    Write-Output $Message
}

function ConvertTo-PlainList {
    # Advanced hunting can return make_set() columns as a JSON string ('["a","b"]') or an array.
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string] -and $Value.TrimStart().StartsWith('[')) {
        try { return ((@($Value | ConvertFrom-Json)) -join ', ') } catch { return $Value }
    }
    return (@($Value) -join ', ')
}

function Get-ListVariable {
    # Reads a comma-separated Automation variable; falls back to the default list.
    param([string]$Name, [string[]]$Default)
    try {
        $v = Get-AutomationVariable -Name $Name -ErrorAction Stop
        if (-not [string]::IsNullOrWhiteSpace($v)) {
            return @($v -split ',' | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
        }
    } catch { }
    return @($Default | ForEach-Object { $_.ToLowerInvariant() })
}

function Test-DomainInList {
    # True if the domain equals, or is a subdomain of, any entry in the list.
    param([string]$Domain, [string[]]$List)
    foreach ($entry in $List) {
        if ($Domain -eq $entry -or $Domain.EndsWith(".$entry")) { return $true }
    }
    return $false
}

function Get-MiToken {
    # Token for the Automation account's system-assigned managed identity.
    param([string]$Resource)
    $headers = @{ 'X-IDENTITY-HEADER' = $env:IDENTITY_HEADER; 'Metadata' = 'True' }
    $uri     = "$($env:IDENTITY_ENDPOINT)?resource=$Resource"
    return (Invoke-RestMethod -Method Get -Uri $uri -Headers $headers).access_token
}

function Get-TokenRoles {
    # Decodes the JWT payload and returns its app roles - used as a pre-flight check.
    param([string]$Token)
    $p = $Token.Split('.')[1].Replace('-', '+').Replace('_', '/')
    switch ($p.Length % 4) { 2 { $p += '==' } 3 { $p += '=' } }
    $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json
    if ($claims.PSObject.Properties.Name -contains 'roles') { return @($claims.roles) }
    return @()
}

function ConvertTo-KqlList {
    param([string[]]$Items)
    return (($Items | ForEach-Object { "'" + ($_ -replace "'", "") + "'" }) -join ', ')
}

#endregion

#region -- Pre-flight ------------------------------------------------------------

function Invoke-PreFlight {
    Write-Line '[*] Pre-flight checks'
    Write-Line '---------------------------------------------------------'

    if ([string]::IsNullOrEmpty($env:IDENTITY_ENDPOINT) -or [string]::IsNullOrEmpty($env:IDENTITY_HEADER)) {
        throw 'Managed identity endpoint not detected. Automation account > Identity > System assigned > On.'
    }
    Write-Line '  [OK] Managed identity endpoint detected'
    Write-Line "  [OK] PowerShell $($PSVersionTable.PSVersion)"

    $tokens = @{
        Graph    = Get-MiToken -Resource $Script:GraphApi
        Defender = Get-MiToken -Resource $Script:DefenderRes
    }

    $checks = @(
        @{ Name = 'Graph';    Role = 'ThreatHunting.Read.All' }
        @{ Name = 'Defender'; Role = 'Ti.ReadWrite.All' }
    )
    $ok = $true
    foreach ($c in $checks) {
        $roles = @(Get-TokenRoles -Token $tokens[$c.Name])
        if ($roles -contains $c.Role) {
            Write-Line "  [OK] $($c.Name) token has $($c.Role)"
        } else {
            Write-Line "  [X] $($c.Name) token is missing $($c.Role) (has: $($roles -join ', '))"
            $ok = $false
        }
    }
    if (-not $ok) {
        throw 'Missing app roles. Grant them to the managed identity, or wait 15-30 minutes after granting and re-run.'
    }
    Write-Line '---------------------------------------------------------'
    Write-Line ''
    $Script:Tokens = $tokens
}

#endregion

#region -- Hunting ---------------------------------------------------------------

function Get-AgentDomains {
    param([string]$Token, [string[]]$AgentProcesses, [string[]]$NodeMarkers)

    $kql = @"
let agentProcesses = dynamic([$(ConvertTo-KqlList $AgentProcesses)]);
let nodeMarkers = dynamic([$(ConvertTo-KqlList $NodeMarkers)]);
DeviceNetworkEvents
| where Timestamp > ago($($LookbackHours)h)
| where isnotempty(RemoteUrl)
| where InitiatingProcessFileName in~ (agentProcesses)
    or (InitiatingProcessFileName =~ "node.exe" and InitiatingProcessCommandLine has_any (nodeMarkers))
// claude.exe is both Claude Code (CLI) and the Claude desktop app (Electron). The desktop
// app's traffic comes from Electron child processes ("--type=..."), so drop those.
| where not(InitiatingProcessFileName =~ "claude.exe" and InitiatingProcessCommandLine has "--type=")
| extend HostPart = iff(RemoteUrl has "://", tostring(parse_url(RemoteUrl).Host), tostring(split(RemoteUrl, "/")[0]))
| extend Domain = tolower(trim_end(@"\.", tostring(split(HostPart, ":")[0])))
| where Domain matches regex @"^[a-z0-9-]+(\.[a-z0-9-]+)+$" and not(Domain matches regex @"^[0-9.]+$")
| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Connections = count(),
            Devices = dcount(DeviceId), DeviceNames = make_set(DeviceName, 5),
            Processes = make_set(InitiatingProcessFileName, 5) by Domain
| order by FirstSeen asc
"@

    Write-Line "[*] Hunting: AI agent connections in the last $LookbackHours hour(s)"
    $body = @{ Query = $kql } | ConvertTo-Json
    $resp = Invoke-RestMethod -Method Post -Uri "$Script:GraphApi/v1.0/security/runHuntingQuery" `
                -Headers @{ Authorization = "Bearer $Token" } `
                -ContentType 'application/json; charset=utf-8' -Body $body

    $rows = @()
    if ($resp.PSObject.Properties.Name -contains 'results' -and $null -ne $resp.results) {
        $rows = @($resp.results)
    }
    Write-Line "   $($rows.Count) distinct domain(s) contacted by agent processes"
    Write-Line ''
    $Script:Rows = $rows
}

#endregion

#region -- Indicators ------------------------------------------------------------

function Get-ExistingDomainIndicators {
    param([string]$Token)
    $uri  = "$Script:DefenderApi/api/indicators?`$filter=indicatorType+eq+'DomainName'"
    $resp = Invoke-RestMethod -Method Get -Uri $uri -Headers @{ Authorization = "Bearer $Token" }
    $map = @{}
    if ($resp.PSObject.Properties.Name -contains 'value' -and $null -ne $resp.value) {
        foreach ($i in @($resp.value)) {
            $act = if ($i.PSObject.Properties.Name -contains 'action') { [string]$i.action } else { 'Unknown' }
            $map[([string]$i.indicatorValue).ToLowerInvariant()] = $act
        }
    }
    $allowed = @($map.Values | Where-Object { $_ -eq 'Allowed' }).Count
    Write-Line "[*] $($map.Count) existing domain indicator(s) in the tenant ($allowed Allow = sanctioned)"
    Write-Line ''
    $Script:Existing = $map
}

function New-AuditIndicator {
    param([string]$Token, $Row)

    $procs   = ConvertTo-PlainList $Row.Processes
    $devices = ConvertTo-PlainList $Row.DeviceNames

    $body = @{
        indicatorValue     = $Row.Domain
        indicatorType      = 'DomainName'
        action             = $IndicatorAction
        generateAlert      = $true
        severity           = 'Medium'
        title              = "AI agent endpoint (auto, $IndicatorAction): $($Row.Domain)"
        description        = "New remote endpoint used by AI agent process(es) $procs on $($Row.Devices) device(s) ($devices). First seen $($Row.FirstSeen) UTC. Created by runbook $Script:RunbookName."
        recommendedActions = 'Confirm whether this is an approved MCP server. Approved: change this indicator''s action to Allow (do not delete it - the runbook would re-create it). Not approved: keep or set the action to Block.'
    } | ConvertTo-Json

    Invoke-RestMethod -Method Post -Uri "$Script:DefenderApi/api/indicators" `
        -Headers @{ Authorization = "Bearer $Token" } `
        -ContentType 'application/json; charset=utf-8' -Body $body | Out-Null
}

#endregion

#region -- Main ------------------------------------------------------------------

Write-Line '==========================================================='
Write-Line "[*]  $Script:RunbookName v$Script:Version"
Write-Line '[*] Sean O''Farrell | https://cloud-secure.ai/'
Write-Line "[*] $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')) UTC"
if ($DryRun) { Write-Line '[*] DRY RUN - no indicators will be created' }
Write-Line '==========================================================='
Write-Line ''

try {
    Invoke-PreFlight
    $tokens = $Script:Tokens

    # @() keeps an empty list as an empty array - PowerShell turns a returned empty array
    # into $null, and .Count on $null throws under Set-StrictMode -Version Latest.
    $agentProcesses = @(Get-ListVariable -Name 'MCP-AgentProcesses'    -Default $Script:DefaultAgentProcesses)
    $nodeMarkers    = @(Get-ListVariable -Name 'MCP-NodeAgentMarkers'  -Default $Script:DefaultNodeMarkers)
    $neverBlock     = @(Get-ListVariable -Name 'MCP-NeverBlockDomains' -Default $Script:DefaultNeverBlock)
    $sanctioned     = @(Get-ListVariable -Name 'MCP-SanctionedDomains' -Default $Script:DefaultSanctioned)

    Write-Line '[*]  Configuration'
    Write-Line "   Agent processes:   $($agentProcesses -join ', ')"
    Write-Line "   node.exe markers:  $($nodeMarkers -join ', ')"
    Write-Line "   Never-block:       $($neverBlock.Count) domain(s)"
    Write-Line "   Sanctioned:        $(if ($sanctioned.Count) { $sanctioned -join ', ' } else { '(none)' })"
    Write-Line "   Lookback / cap:    $LookbackHours h / $MaxNewIndicators"
    Write-Line "   New indicators:    $IndicatorAction"
    Write-Line ''

    Get-AgentDomains -Token $tokens.Graph -AgentProcesses $agentProcesses -NodeMarkers $nodeMarkers
    Get-ExistingDomainIndicators -Token $tokens.Defender
    $rows     = @($Script:Rows)
    $existing = $Script:Existing
    $Script:Counters.DomainsFound = $rows.Count

    $report = [System.Collections.Generic.List[object]]::new()

    foreach ($row in $rows) {
        $domain = ([string]$row.Domain).ToLowerInvariant()
        $status = $null

        if (Test-DomainInList -Domain $domain -List $neverBlock) {
            $status = 'Never-block'; $Script:Counters.NeverBlock++
        } elseif (Test-DomainInList -Domain $domain -List $sanctioned) {
            $status = 'Sanctioned'; $Script:Counters.Sanctioned++
        } elseif ($existing.ContainsKey($domain) -and $existing[$domain] -eq 'Allowed') {
            $status = 'Sanctioned (Allow)'; $Script:Counters.Sanctioned++
        } elseif ($existing.ContainsKey($domain)) {
            $status = "Indicator exists ($($existing[$domain]))"; $Script:Counters.AlreadyIndicated++
        } elseif (($Script:Counters.Created + $Script:Counters.WouldCreate) -ge $MaxNewIndicators) {
            $status = 'Skipped (cap)'; $Script:Counters.SkippedByCap++
        } elseif ($DryRun) {
            $status = "Would create ($IndicatorAction)"; $Script:Counters.WouldCreate++
        } else {
            try {
                New-AuditIndicator -Token $tokens.Defender -Row $row
                $status = "Created ($IndicatorAction)"; $Script:Counters.Created++
            } catch {
                $status = 'FAILED'; $Script:Counters.Failed++
                Write-Warning "[!]  Failed to create indicator for ${domain}: $($_.Exception.Message)"
            }
        }

        $report.Add([pscustomobject]@{
            Domain    = $domain
            Status    = $status
            Processes = ConvertTo-PlainList $row.Processes
            Devices   = $row.Devices
            Conns     = $row.Connections
            FirstSeen = $row.FirstSeen
        })
    }

    if ($report.Count -gt 0) {
        Write-Line '[*] Results'
        Write-Line ($report | Sort-Object Status, Domain | Format-Table -AutoSize | Out-String -Width 220)
    }

    Write-Line '==========================================================='
    Write-Line '[*] Summary'
    foreach ($k in $Script:Counters.Keys) { Write-Line ("   {0,-17} {1}" -f $k, $Script:Counters[$k]) }
    Write-Line '==========================================================='

    if ($Script:Counters.Failed -gt 0) {
        throw "$($Script:Counters.Failed) indicator(s) failed to create - see warnings above."
    }
    Write-Line '[OK] Runbook completed successfully'
}
catch {
    Write-Line '==========================================================='
    Write-Error "[X] Runbook failed: $($_.Exception.Message)"
    throw
}

#endregion
