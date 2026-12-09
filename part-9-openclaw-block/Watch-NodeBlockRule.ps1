<#
.SYNOPSIS
    Waits for the Agent 365 OpenClaw block (Windows Firewall rules for node.exe) to arrive on
    this device, and logs how long it took.

.DESCRIPTION
    When you block OpenClaw on the Agent 365 Shadow AI page, Agent 365 creates an Intune device
    configuration profile (A365 - Block OpenClaw). Intune delivers two outbound Windows Firewall
    rules that block node.exe. This script checks the active firewall store every
    -IntervalSeconds until rules whose display name matches -RuleNamePattern appear, writing a
    timestamped line to the console and to -LogPath each time.

    Use -WaitForRemoval to time the opposite: how long the rules take to disappear after the
    block is lifted or the assignment is removed.

    Read-only. It does not change any firewall rule. Run it in a window you leave alone:
    clicking inside a PowerShell window can pause its output (QuickEdit mode).

.PARAMETER LogPath
    File to append the timing log to. Default: .\block-timing.log

.PARAMETER IntervalSeconds
    Seconds between checks. Default: 30.

.PARAMETER RuleNamePattern
    Wildcard pattern for the rule display names. Default: *nodejs*

.PARAMETER WaitForRemoval
    Wait until the rules are gone, rather than until they appear.

.EXAMPLE
    .\Watch-NodeBlockRule.ps1 -LogPath C:\Contoso\block-timing.log

.EXAMPLE
    .\Watch-NodeBlockRule.ps1 -WaitForRemoval

.NOTES
    Companion to https://cloud-secure.ai/2026/12/08/defender-ai-agent-runtime-protection-part-9/
    Author: Sean O'Farrell - cloud-secure.ai. Provided as-is, test in a lab first.
#>
[CmdletBinding()]
param(
    [string]$LogPath = '.\block-timing.log',
    [ValidateRange(5, 3600)][int]$IntervalSeconds = 30,
    [string]$RuleNamePattern = '*nodejs*',
    [switch]$WaitForRemoval
)

function Write-Log([string]$Text) {
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Text
    Write-Host $line
    Add-Content -Path $LogPath -Value $line
}

$target = if ($WaitForRemoval) { 'removal' } else { 'arrival' }
Write-Log "Start: waiting for $target of firewall rules matching '$RuleNamePattern'"

while ($true) {
    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
               Where-Object { $_.DisplayName -like $RuleNamePattern })
    Write-Log ("rules={0}" -f $rules.Count)

    $done = if ($WaitForRemoval) { $rules.Count -eq 0 } else { $rules.Count -gt 0 }
    if ($done) { break }
    Start-Sleep -Seconds $IntervalSeconds
}

if ($WaitForRemoval) {
    Write-Log 'BLOCK LIFTED: no matching rules in the active store'
} else {
    Write-Log 'BLOCK LANDED'
    $rules | ForEach-Object {
        $app = ($_ | Get-NetFirewallApplicationFilter).Program
        Write-Log ("  {0} | {1} | {2} | {3}" -f $_.DisplayName, $_.Direction, $_.Action, $app)
    }
}
