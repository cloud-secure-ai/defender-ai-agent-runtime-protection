<#
.SYNOPSIS
    [*] Makes Claude Code, Gemini CLI and GitHub Copilot CLI each call their remote MCP server,
    so Defender for Endpoint records the connections - and shows whether each one is blocked.

.DESCRIPTION
    Lab helper for part 5 of the cloud-secure.ai Defender AI agent runtime protection series.

    For each agent it:
      1. Checks raw HTTPS reachability of the MCP server's domain from PowerShell
         (Connected, or Blocked when network protection resets the TLS handshake).
      2. Runs the agent non-interactively with a prompt that uses its MCP tool. The agent
         connects to the server at start-up to list its tools, so the connection is recorded
         in DeviceNetworkEvents even if the tool call itself is refused.
      3. Saves the full agent output to a log file and prints a summary table.

    Run it once before the runbook creates its indicators (Phase Before) and again after the
    device has picked them up (Phase After) for matching screenshots.

    | Agent              | MCP server                      | Process                     |
    |--------------------|---------------------------------|-----------------------------|
    | Claude Code        | https://mcp.deepwiki.com/mcp    | claude.exe                  |
    | Gemini CLI         | https://gitmcp.io/docs          | node.exe (gemini)           |
    | GitHub Copilot CLI | https://huggingface.co/mcp      | node.exe (copilot)          |

.PARAMETER Phase
    Label for the run: Before or After. Used in the log folder name and the summary.

.PARAMETER Folder
    Working folder the agents run in. Default: the current folder.

.PARAMETER TimeoutSeconds
    Maximum time to wait for each agent. Default 180.

.PARAMETER GeminiModel
    Optional Gemini model name (passed as -m), for when the default model returns 503 high demand.

.PARAMETER CopilotServer
    Name of the MCP server added to Copilot CLI. Default huggingface (use deepwiki if you swapped it).

.EXAMPLE
    .\Invoke-McpAgentTest.ps1 -Phase Before

.EXAMPLE
    .\Invoke-McpAgentTest.ps1 -Phase After

.NOTES
    Author:   Sean O'Farrell
    Website:  https://cloud-secure.ai/
    Version:  1.1.0
    Created:  October 2026

    Requires the agents already installed, signed in and configured with their MCP servers.
    Turn off any TLS-inspecting proxy (for example the Global Secure Access client) first,
    so the only thing that can block a connection is Defender for Endpoint.
#>

param(
    [ValidateSet('Before', 'After')] [string]$Phase = 'Before',
    [string]$Folder = (Get-Location).Path,
    [int]$TimeoutSeconds = 180,
    [string]$CopilotServer = 'huggingface',
    [string]$GeminiModel
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Folder)) { throw "Folder not found: $Folder" }
Set-Location $Folder

$stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
$logDir = Join-Path $Folder "mcp-test-$Phase-$stamp"
New-Item -ItemType Directory -Path $logDir -Force | Out-Null

$copilotHost = if ($CopilotServer -eq 'deepwiki') { 'mcp.deepwiki.com' } else { 'huggingface.co' }

# Gemini CLI asks before each MCP tool call unless the server is trusted - trust gitmcp for the test
$geminiSettings = "$env:USERPROFILE\.gemini\settings.json"
if (Test-Path $geminiSettings) {
    $s = Get-Content $geminiSettings -Raw | ConvertFrom-Json
    if ($s.PSObject.Properties['mcpServers'] -and $s.mcpServers.PSObject.Properties['gitmcp']) {
        $s.mcpServers.gitmcp | Add-Member trust $true -Force
        $s | ConvertTo-Json -Depth 10 | Set-Content $geminiSettings -Encoding utf8
    }
}

function Resolve-Agent([string]$Name) {
    # npm installs provide .cmd shims - prefer them so execution policy can't block a .ps1 shim
    foreach ($n in @("$Name.cmd", "$Name.exe", $Name)) {
        $c = Get-Command $n -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($c) { return $c.Source }
    }
    return $null
}

$tests = @(
    [pscustomobject]@{
        Agent = 'Claude Code'; Server = 'deepwiki'; Domain = 'mcp.deepwiki.com'; Exe = (Resolve-Agent 'claude')
        Args  = @('-p', 'Use the deepwiki MCP tool to summarise the microsoft/vscode repository in two lines. If the tool fails, say exactly what error you got.',
                  '--allowedTools', 'mcp__deepwiki')
    }
    [pscustomobject]@{
        Agent = 'Gemini CLI'; Server = 'gitmcp'; Domain = 'gitmcp.io'; Exe = (Resolve-Agent 'gemini')
        # Headless Gemini denies any tool needing approval, so approve for this lab run only and
        # start just the gitmcp server
        Args  = @('-p', 'Use the gitmcp MCP tool to fetch the README of the microsoft/vscode repository and summarise it in two lines. If the tool fails, say exactly what error you got.',
                  '--approval-mode', 'yolo', '--allowed-mcp-server-names', 'gitmcp') + $(if ($GeminiModel) { @('-m', $GeminiModel) } else { @() })
    }
    [pscustomobject]@{
        Agent = 'GitHub Copilot CLI'; Server = $CopilotServer; Domain = $copilotHost; Exe = (Resolve-Agent 'copilot')
        Args  = @('-p', "Use the $CopilotServer MCP server to look up three popular text-classification models (or summarise microsoft/vscode if that is the only tool). If the tool fails, say exactly what error you got.",
                  '--allow-tool', $CopilotServer)
    }
)

Write-Host "==========================================================="
Write-Host "[*] MCP agent test - $Phase - $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
Write-Host "[*] $Folder   [*] logs: $logDir"
Write-Host "==========================================================="

$results = foreach ($t in $tests) {
    Write-Host ""
    Write-Host ">  $($t.Agent) -> $($t.Server) ($($t.Domain))"

    # 1. Raw HTTPS reachability from PowerShell
    $tls = try {
        Invoke-WebRequest -Uri "https://$($t.Domain)/" -Method Head -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop | Out-Null
        'Connected'
    } catch {
        $msg = $_.Exception.Message
        if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) { 'Connected' }   # HTTP error = TLS worked
        elseif ($msg -match 'SSL|TLS|forcibly closed|reset|handshake|secure channel') { 'Blocked (TLS reset)' }
        else { $first = $msg.Split([Environment]::NewLine)[0]; "Error: $($first.Substring(0, [Math]::Min(60, $first.Length)))" }
    }
    Write-Host "   [*] HTTPS from PowerShell: $tls"

    # 2. Run the agent
    if (-not $t.Exe) {
        Write-Host "   [X] $($t.Agent) not found on PATH - skipped"
        [pscustomobject]@{ Phase = $Phase; Agent = $t.Agent; Domain = $t.Domain; HTTPS = $tls; Agent_run = 'Not installed'; Log = '' }
        continue
    }

    $log   = Join-Path $logDir ("{0}.log" -f ($t.Agent -replace '\s', '-'))
    $start = Get-Date
    $job = Start-Job -ScriptBlock {
        param($dir, $exe, $a)
        Set-Location $dir
        # $null on stdin closes it, so CLIs that read piped input don't wait for it
        $null | & $exe @a 2>&1 | Out-String -Width 400
    } -ArgumentList $Folder, $t.Exe, $t.Args

    $done = Wait-Job $job -Timeout $TimeoutSeconds
    if ($done) {
        $out = Receive-Job $job
        $status = if ($out -match 'ECONNRESET|EPROTO|handshake failed|failed to connect|connection (refused|reset)|fetch failed|MCP error|tool .* (unavailable|failed)') { 'Ran - tool error reported' } else { 'Ran - tool answered' }
    } else {
        Stop-Job $job
        $out = "Timed out after $TimeoutSeconds seconds."
        $status = 'Timed out'
    }
    Remove-Job $job -Force
    Set-Content -Path $log -Value $out -Encoding utf8
    $secs = [int]((Get-Date) - $start).TotalSeconds

    $preview = ($out -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 4) -join "`n      "
    Write-Host "   [*] $status in $secs s"
    Write-Host "      $preview"

    [pscustomobject]@{ Phase = $Phase; Agent = $t.Agent; Domain = $t.Domain; HTTPS = $tls; Agent_run = $status; Log = (Split-Path $log -Leaf) }
}

Write-Host ""
Write-Host "[*] Summary - $Phase"
Write-Host ($results | Format-Table Agent, Domain, HTTPS, Agent_run -AutoSize | Out-String -Width 220)
$results | Export-Csv (Join-Path $logDir 'summary.csv') -NoTypeInformation -Encoding utf8

Write-Host "[*] Advanced hunting (allow a few minutes for events to arrive):"
Write-Host @'
DeviceNetworkEvents
| where Timestamp > ago(2h)
| where RemoteUrl has_any ("deepwiki.com", "gitmcp.io", "huggingface.co")
| summarize FirstSeen = min(Timestamp), Connections = count() by RemoteUrl, InitiatingProcessFileName
'@
