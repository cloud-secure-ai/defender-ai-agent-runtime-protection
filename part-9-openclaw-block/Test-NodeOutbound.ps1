<#
.SYNOPSIS
    Tests whether node.exe can make an outbound HTTPS connection, to confirm the Agent 365
    OpenClaw block, and compares it with a non-Node client.

.DESCRIPTION
    The Agent 365 OpenClaw block is a pair of outbound Windows Firewall rules for node.exe.
    npm can hide the block by serving cached data, so this script tests node.exe directly.

    For each node.exe it finds (the one on PATH, plus any paths you pass in -NodePath) it makes
    one HTTPS request to -Url and reports:
      HTTP <code>  the connection worked, node.exe is NOT blocked
      ERR EACCES   Windows refused the connection, the firewall block is working

    It then makes the same request with curl.exe, which is not Node, to show the rest of the
    device's network is unaffected.

    The firewall rules match the full path to node.exe. Pass a copy of node.exe in another
    folder with -NodePath to see whether that copy is covered.

    Read-only. It makes two or more web requests and changes nothing.

.PARAMETER Url
    HTTPS address to request. Default: https://registry.npmjs.org

.PARAMETER NodePath
    Extra node.exe paths to test, for example a copy outside Program Files.

.EXAMPLE
    .\Test-NodeOutbound.ps1

.EXAMPLE
    .\Test-NodeOutbound.ps1 -NodePath 'C:\Contoso\nodetest\node.exe'

.NOTES
    Companion to https://cloud-secure.ai/2026/12/08/defender-ai-agent-runtime-protection-part-9/
    Author: Sean O'Farrell - cloud-secure.ai. Provided as-is, test in a lab first.
#>
[CmdletBinding()]
param(
    [string]$Url = 'https://registry.npmjs.org',
    [string[]]$NodePath = @()
)

$js = "require('https').get('$Url',r=>console.log('HTTP '+r.statusCode)).on('error',e=>console.log('ERR '+e.code))"

$paths = @()
$onPath = Get-Command node.exe -ErrorAction SilentlyContinue
if ($onPath) { $paths += $onPath.Source }
$paths += $NodePath
$paths = @($paths | Where-Object { $_ } | Select-Object -Unique)

if (-not $paths) {
    Write-Warning 'No node.exe found on PATH and none passed with -NodePath.'
}

$results = @(foreach ($p in $paths) {
    if (-not (Test-Path -LiteralPath $p)) {
        [pscustomobject]@{ Client = 'node.exe'; Path = $p; Result = 'not found'; Blocked = $null }
        continue
    }
    $out = (& $p -e $js 2>&1 | Select-Object -First 1) -as [string]
    [pscustomobject]@{
        Client  = 'node.exe'
        Path    = $p
        Result  = $out
        Blocked = ($out -like 'ERR EACCES*')
    }
})

$curl = Get-Command curl.exe -ErrorAction SilentlyContinue
if ($curl) {
    $code = & $curl.Source -s -o NUL -w '%{http_code}' --max-time 15 $Url
    $results += [pscustomobject]@{
        Client  = 'curl.exe'
        Path    = $curl.Source
        Result  = "HTTP $code"
        Blocked = ($code -eq '000')
    }
}

$results | Format-Table -AutoSize
