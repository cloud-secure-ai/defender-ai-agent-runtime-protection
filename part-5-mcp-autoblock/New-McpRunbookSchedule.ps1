<#
.SYNOPSIS
    [*] Creates an hourly schedule in Azure Automation and links it to the MCP-ServerAutoBlock runbook.

.DESCRIPTION
    One-off setup script, run interactively by an administrator. Can be run with no
    parameters at all: it prompts for the tenant, and finds the Automation account that
    holds the runbook (offering a choice if there is more than one).

      1. Signs in to Azure and selects the subscription.
      2. Finds the Automation account and checks the runbook is published (a draft-only
         runbook can't be scheduled).
      3. Creates a recurring schedule that runs every hour, starting at the next full hour.
         An existing schedule with the same name is reused.
      4. Links the schedule to the runbook with the runbook parameters. An existing link is
         replaced so that changed parameters take effect.

    Idempotent and safe to re-run. Supports -WhatIf. No tenant-specific IDs are hard-coded.

.PARAMETER TenantId
    Tenant to sign in to - a tenant GUID or a domain such as contoso.onmicrosoft.com.
    Prompted for if not given.

.PARAMETER SubscriptionId
    Subscription holding the Automation account. Optional - otherwise the subscription
    chosen at sign-in is used.

.PARAMETER ResourceGroupName
    Resource group of the Automation account. Optional - found automatically.

.PARAMETER AutomationAccountName
    Name of the Automation account. Optional - found automatically.

.PARAMETER RunbookName
    Runbook to schedule. Default MCP-ServerAutoBlock.

.PARAMETER ScheduleName
    Name of the schedule. Default MCP-ServerAutoBlock-Hourly. No special characters.

.PARAMETER TimeZone
    Schedule time zone. Defaults to this computer's time zone ID (as in the Learn example).

.PARAMETER IndicatorAction
    Passed to the runbook: Block (default) or Audit.

.PARAMETER LookbackHours
    Passed to the runbook. Default 2 - overlaps the hourly schedule.

.PARAMETER MaxNewIndicators
    Passed to the runbook. Default 20.

.EXAMPLE
    .\New-McpRunbookSchedule.ps1
    Prompts for the tenant and finds everything else.

.EXAMPLE
    .\New-McpRunbookSchedule.ps1 -TenantId contoso.onmicrosoft.com -ResourceGroupName rg-mcp-automation -AutomationAccountName aa-mcp-indicators

.EXAMPLE
    .\New-McpRunbookSchedule.ps1 -TenantId contoso.onmicrosoft.com -ResourceGroupName rg-mcp-automation -AutomationAccountName aa-mcp-indicators -IndicatorAction Audit -WhatIf

.NOTES
    Author:   Sean O'Farrell
    Website:  https://cloud-secure.ai/
    Version:  1.1.0
    Created:  October 2026

    Requires: Az.Accounts and Az.Automation modules (Install-Module Az -Scope CurrentUser)
    Run as:   Automation Contributor (or Contributor) on the Automation account
    Learn:    Schedules run at most once an hour - see "Manage schedules in Azure Automation".
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)] [string]$TenantId,
    [Parameter(Mandatory = $false)] [string]$SubscriptionId,
    [Parameter(Mandatory = $false)] [string]$ResourceGroupName,
    [Parameter(Mandatory = $false)] [string]$AutomationAccountName,
    [Parameter(Mandatory = $false)] [string]$RunbookName  = 'MCP-ServerAutoBlock',
    [Parameter(Mandatory = $false)] [ValidatePattern('^[A-Za-z0-9_-]+$')] [string]$ScheduleName = 'MCP-ServerAutoBlock-Hourly',
    [Parameter(Mandatory = $false)] [string]$TimeZone     = ([System.TimeZoneInfo]::Local).Id,
    [Parameter(Mandatory = $false)] [ValidateSet('Block', 'Audit')] [string]$IndicatorAction = 'Block',
    [Parameter(Mandatory = $false)] [ValidateRange(1, 720)] [int]$LookbackHours    = 2,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [int]$MaxNewIndicators = 20
)

$ErrorActionPreference = 'Stop'

try {
    # -- 1. Sign in ------------------------------------------------------------
    while ([string]::IsNullOrWhiteSpace($TenantId)) {
        $TenantId = (Read-Host '[*] Tenant ID or domain (for example contoso.onmicrosoft.com)').Trim()
    }

    Write-Host '[*] Signing in to Azure...'
    Connect-AzAccount -Tenant $TenantId | Out-Null
    if ($SubscriptionId) { Set-AzContext -Subscription $SubscriptionId | Out-Null }
    $ctx = Get-AzContext
    Write-Host "[OK] $($ctx.Account.Id) | subscription $($ctx.Subscription.Name)"

    # -- 2. Find the Automation account and runbook ----------------------------
    if ([string]::IsNullOrWhiteSpace($AutomationAccountName) -or [string]::IsNullOrWhiteSpace($ResourceGroupName)) {
        Write-Host "[*] Looking for Automation accounts containing runbook '$RunbookName'..."
        $candidates = @(
            Get-AzAutomationAccount |
                Where-Object { -not $AutomationAccountName -or $_.AutomationAccountName -eq $AutomationAccountName } |
                Where-Object { -not $ResourceGroupName     -or $_.ResourceGroupName     -eq $ResourceGroupName } |
                Where-Object {
                    Get-AzAutomationRunbook -ResourceGroupName $_.ResourceGroupName `
                        -AutomationAccountName $_.AutomationAccountName -Name $RunbookName -ErrorAction SilentlyContinue
                }
        )

        if ($candidates.Count -eq 0) {
            throw "No Automation account in subscription '$($ctx.Subscription.Name)' has a runbook named '$RunbookName'. Check the subscription, or pass -SubscriptionId / -AutomationAccountName."
        }
        if ($candidates.Count -eq 1) {
            $chosen = $candidates[0]
        } else {
            Write-Host "More than one Automation account has '$RunbookName':"
            for ($i = 0; $i -lt $candidates.Count; $i++) {
                Write-Host ("  [{0}] {1}  (resource group {2})" -f ($i + 1), $candidates[$i].AutomationAccountName, $candidates[$i].ResourceGroupName)
            }
            do {
                $pick = Read-Host "Choose 1-$($candidates.Count)"
            } until ($pick -match '^\d+$' -and [int]$pick -ge 1 -and [int]$pick -le $candidates.Count)
            $chosen = $candidates[[int]$pick - 1]
        }
        $AutomationAccountName = $chosen.AutomationAccountName
        $ResourceGroupName     = $chosen.ResourceGroupName
    }
    Write-Host "[*] Automation account: $AutomationAccountName (resource group $ResourceGroupName)"

    $aa = @{ ResourceGroupName = $ResourceGroupName; AutomationAccountName = $AutomationAccountName }

    $rb = Get-AzAutomationRunbook @aa -Name $RunbookName
    if ($rb.State -ne 'Published' -and $rb.State -ne 'Edit') {
        throw "Runbook '$RunbookName' is in state '$($rb.State)'. Publish it first (Edit > Publish)."
    }
    if ($rb.State -eq 'Edit') {
        Write-Warning "[!]  '$RunbookName' has unpublished edits. Scheduled runs use the PUBLISHED version - publish if the latest script should run."
    }
    Write-Host "[*] Runbook: $RunbookName ($($rb.State))"

    # -- 3. Schedule - every hour from the next full hour ----------------------
    $schedule = Get-AzAutomationSchedule @aa -Name $ScheduleName -ErrorAction SilentlyContinue
    if ($schedule) {
        Write-Host "[*]  Schedule '$ScheduleName' already exists - reusing it (next run $($schedule.NextRun))"
    } else {
        $now   = Get-Date
        $start = $now.Date.AddHours($now.Hour + 1)                 # next full hour
        if (($start - $now).TotalMinutes -lt 10) { $start = $start.AddHours(1) }  # keep a safe margin

        if ($PSCmdlet.ShouldProcess($ScheduleName, "Create hourly schedule starting $start ($TimeZone)")) {
            $schedule = New-AzAutomationSchedule @aa -Name $ScheduleName `
                -StartTime $start -HourInterval 1 -TimeZone $TimeZone `
                -Description "Runs $RunbookName every hour"
            Write-Host "[OK] Schedule '$ScheduleName' created - every hour from $start ($TimeZone)"
        }
    }

    # -- 4. Link the schedule to the runbook with its parameters ---------------
    $params = @{
        DryRun           = $false
        LookbackHours    = $LookbackHours
        MaxNewIndicators = $MaxNewIndicators
        IndicatorAction  = $IndicatorAction
    }

    $link = Get-AzAutomationScheduledRunbook @aa -RunbookName $RunbookName -ScheduleName $ScheduleName -ErrorAction SilentlyContinue
    if ($link -and $PSCmdlet.ShouldProcess("$RunbookName <-> $ScheduleName", 'Replace existing link')) {
        Unregister-AzAutomationScheduledRunbook @aa -RunbookName $RunbookName -ScheduleName $ScheduleName -Force
        Write-Host '[*]  Existing link removed - re-linking with current parameters'
    }

    if ($PSCmdlet.ShouldProcess("$RunbookName <-> $ScheduleName", "Link with parameters $($params | ConvertTo-Json -Compress)")) {
        Register-AzAutomationScheduledRunbook @aa -Name $RunbookName -ScheduleName $ScheduleName -Parameters $params | Out-Null
        Write-Host "[OK] '$RunbookName' linked to '$ScheduleName'"
    }

    # -- Summary ---------------------------------------------------------------
    Write-Host ''
    Write-Host '[*] Schedule linked to the runbook'
    Get-AzAutomationScheduledRunbook @aa -RunbookName $RunbookName -ScheduleName $ScheduleName -ErrorAction SilentlyContinue |
        Select-Object RunbookName, ScheduleName, @{ n = 'Parameters'; e = { $_.Parameters | ConvertTo-Json -Compress } } |
        Format-List | Out-Host
    Get-AzAutomationSchedule @aa -Name $ScheduleName -ErrorAction SilentlyContinue |
        Select-Object Name, IsEnabled, Frequency, Interval, StartTime, NextRun, TimeZone |
        Format-List | Out-Host
}
catch {
    Write-Error "[X] $($_.Exception.Message)"
    throw
}
