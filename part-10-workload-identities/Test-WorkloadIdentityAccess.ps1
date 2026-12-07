<#
.SYNOPSIS
    Requests a Microsoft Graph access token as a service principal, to test Conditional Access
    for workload identities. Shows whether the token was issued or blocked, and why.

.DESCRIPTION
    Uses the OAuth 2.0 client credentials flow with a client secret. The secret is read as a
    secure string and is never written to the screen or to disk. The token itself is never shown.

    Use it with a dedicated test app registration (single tenant) to see:
      - a location-based policy block (run it from inside and outside your named location)
      - a risk-based policy block (after confirming the test app compromised in ID Protection)

    Every attempt also appears in Microsoft Entra > Sign-in logs > Service principal sign-ins.

.PARAMETER TenantId
    Your tenant ID or primary domain (for example contoso.onmicrosoft.com).

.PARAMETER ClientId
    The Application (client) ID of the test app registration.

.PARAMETER Scope
    Resource scope to request. Default: https://graph.microsoft.com/.default

.EXAMPLE
    .\Test-WorkloadIdentityAccess.ps1 -TenantId contoso.onmicrosoft.com -ClientId 00000000-0000-0000-0000-000000000000

.NOTES
    Works in Windows PowerShell 5.1 and PowerShell 7. No modules needed.
    Only use against an app registration you own and created for testing.
    Source: https://github.com/cloud-secure-ai/defender-ai-agent-runtime-protection
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$TenantId,
    [Parameter(Mandatory)] [string]$ClientId,
    [string]$Scope = 'https://graph.microsoft.com/.default'
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$secure = Read-Host -Prompt 'Client secret (input hidden)' -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    $secret = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}

$uri = 'https://login.microsoftonline.com/' + $TenantId + '/oauth2/v2.0/token'
$body = @{
    client_id     = $ClientId
    client_secret = $secret
    scope         = $Scope
    grant_type    = 'client_credentials'
}

$when = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'
Write-Host ''
Write-Host ('Token request as ' + $ClientId + ' at ' + $when)

try {
    $response = Invoke-RestMethod -Method POST -Uri $uri -Body $body -ContentType 'application/x-www-form-urlencoded'
    $expires = (Get-Date).AddSeconds([int]$response.expires_in).ToString('HH:mm:ss')
    Write-Host 'RESULT: token issued (access allowed)' -ForegroundColor Green
    Write-Host ('  Token type: ' + $response.token_type + ', expires at ' + $expires + ' local time')
}
catch {
    $raw = $null
    if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $raw = $_.ErrorDetails.Message }
    $err = $null
    if ($raw) { try { $err = $raw | ConvertFrom-Json } catch { $err = $null } }

    Write-Host 'RESULT: token refused' -ForegroundColor Red
    if ($err) {
        Write-Host ('  Error:          ' + $err.error)
        $firstLine = ($err.error_description -split "`r?`n")[0]
        Write-Host ('  Description:    ' + $firstLine)
        if ($err.error_codes) { Write-Host ('  Error codes:    ' + ($err.error_codes -join ', ')) }
        if ($err.correlation_id) { Write-Host ('  Correlation ID: ' + $err.correlation_id) }
        if ($err.error_description -match 'Conditional Access') {
            Write-Host '  Blocked by Conditional Access. Check Service principal sign-ins for the policy that applied.' -ForegroundColor Yellow
        }
    } else {
        Write-Host ('  ' + $_.Exception.Message)
    }
}
finally {
    $secret = $null
    $body = $null
}
