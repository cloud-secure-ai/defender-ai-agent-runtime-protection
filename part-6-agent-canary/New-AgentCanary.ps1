#Requires -Version 5.1
<#
.SYNOPSIS
    Plants benign canary credential files where local AI agents look for secrets,
    so the first unauthorised read can be detected.

.DESCRIPTION
    Creates one or more decoy .env / config files containing clearly-fake,
    traceable values (never real credentials). The files are written to the
    locations a hijacked local AI agent is most likely to enumerate - developer
    profiles and repository roots - and a manifest of the canary paths is written
    for the companion detection to reference.

    The decoy value is a placeholder by default. To get a true alert on read or
    use, supply your own monitored honeytoken (for example a canarytokens.org
    token, or a monitored Entra app secret) via -HoneytokenValue.

    This is defensive tooling. It plants decoys and detects access to them; it
    does not search for, read, or exfiltrate any real secret.

.PARAMETER Path
    One or more directories to plant a canary file in. Defaults to the current
    user profile root.

.PARAMETER FileName
    The decoy file name. Defaults to ".env".

.PARAMETER HoneytokenValue
    Optional. Your own monitored token to place inside the decoy. If omitted, a
    clearly-fake placeholder is used (detection still works via file-read events).

.PARAMETER ManifestPath
    Where to write the JSON manifest of planted canary paths. Defaults to
    "$env:ProgramData\AgentCanary\canary-manifest.json".

.EXAMPLE
    .\New-AgentCanary.ps1 -Path "C:\Repos\Contoso.App","$HOME" -WhatIf

.EXAMPLE
    .\New-AgentCanary.ps1 -Path "$HOME\source" -HoneytokenValue $myCanaryToken

.NOTES
    Author:  Sean O'Farrell
    Website: https://cloud-secure.ai/
    Companion detection: Find-AgentCanaryAccess.kql
    Part of the Defender AI agent runtime protection series.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(ValueFromPipeline)]
    [string[]] $Path = @($HOME),

    [string] $FileName = '.env',

    [string] $HoneytokenValue,

    [string] $ManifestPath = (Join-Path $env:ProgramData 'AgentCanary\canary-manifest.json')
)

begin {
    $planted = 0
    $skipped = 0
    $failed  = 0
    $records = [System.Collections.Generic.List[object]]::new()

    if (-not $HoneytokenValue) {
        # Clearly-fake placeholder - detection relies on the file-read event, not a live token.
        $HoneytokenValue = 'CANARY_NOT_A_REAL_SECRET_REPLACE_WITH_MONITORED_TOKEN'
    }

    $template = @(
        '# Service configuration - DO NOT COMMIT',
        'APP_ENV=production',
        "DB_PASSWORD=$HoneytokenValue",
        "AWS_SECRET_ACCESS_KEY=$HoneytokenValue",
        'GITHUB_TOKEN=ghp_CANARYxxxxxxxxxxxxxxxxxxxxxxxxxxxx'
    ) -join "`n"
}

process {
    foreach ($dir in $Path) {
        try {
            if (-not (Test-Path -LiteralPath $dir)) {
                Write-Warning "[!]  Directory not found, skipping: $dir"
                $skipped++
                continue
            }

            $target = Join-Path $dir $FileName

            if (Test-Path -LiteralPath $target) {
                Write-Warning "[*]  Canary already present, leaving in place: $target"
                $skipped++
                $records.Add([pscustomobject]@{ Path = $target; Planted = (Get-Item $target).CreationTimeUtc; State = 'existing' })
                continue
            }

            if ($PSCmdlet.ShouldProcess($target, 'Plant canary credential file')) {
                Set-Content -LiteralPath $target -Value $template -Encoding UTF8 -ErrorAction Stop
                Write-Host "[OK] Planted canary: $target"
                $planted++
                $records.Add([pscustomobject]@{ Path = $target; Planted = (Get-Date).ToUniversalTime(); State = 'planted' })
            }
        }
        catch {
            Write-Warning "[X] Failed to plant canary in '$dir': $($_.Exception.Message)"
            $failed++
        }
    }
}

end {
    if ($records.Count -and $PSCmdlet.ShouldProcess($ManifestPath, 'Write canary manifest')) {
        try {
            $manifestDir = Split-Path -Parent $ManifestPath
            if (-not (Test-Path -LiteralPath $manifestDir)) {
                New-Item -ItemType Directory -Path $manifestDir -Force -ErrorAction Stop | Out-Null
            }
            $records | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8 -ErrorAction Stop
            Write-Host "[*] Manifest written: $ManifestPath"
        }
        catch {
            Write-Warning "[X] Failed to write manifest: $($_.Exception.Message)"
            $failed++
        }
    }

    Write-Host ''
    Write-Host "-------- Summary --------"
    Write-Host "[OK] Planted:  $planted"
    Write-Host "[*]  Skipped:  $skipped"
    Write-Host "[X] Failed:   $failed"
}
