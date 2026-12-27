param(
    [string]$LaravelEnv = "C:\laragon\www\test5laravel\.env",
    [string]$OutEnv = "D:\epassh\.env",
    [string]$OutConfig = "D:\epassh\config\epassh.json",
    [string]$PublicURL = "https://epassh.example.com"
)

$ErrorActionPreference = "Stop"

if (!(Test-Path $LaravelEnv)) {
    throw "Source Laravel .env not found: $LaravelEnv"
}

$vars = @{}
Get-Content $LaravelEnv | ForEach-Object {
    $line = $_.Trim()
    if (-not $line -or $line.StartsWith("#") -or -not $line.Contains("=")) { return }
    $parts = $line.Split("=", 2)
    $k = $parts[0].Trim()
    $v = $parts[1].Trim()
    if (($v.StartsWith('"') -and $v.EndsWith('"')) -or ($v.StartsWith("'") -and $v.EndsWith("'"))) {
        $v = $v.Substring(1, $v.Length - 2)
    }
    $vars[$k] = $v
}

function Get-Val([string]$key, [string]$default = "") {
    if ($vars.ContainsKey($key) -and $vars[$key] -ne "") { return $vars[$key] }
    return $default
}

$lookupKey = Get-Val "EPASS_PASSPORT_LOOKUP_KEY" (Get-Val "APP_KEY")
$antiQcp = Get-Val "ANTI_QCP" "false"
$attestMode = Get-Val "EPASS_ATTESTATION_MODE" "standard"
$allowExpired = Get-Val "EPASS_ALLOW_EXPIRED_PASSPORTS" "true"

$envContent = @"
# Synced from C:\laragon\www\test5laravel\.env for ePassh testing & production parity
# NOTE: Set EPASSH_PUBLIC_URL to your HTTPS reverse-proxy or Cloudflare Quick Tunnel URL before scanning from phone!
EPASSH_PUBLIC_URL=$PublicURL
EPASSH_LISTEN_ADDR=0.0.0.0:8443
EPASSH_GATEWAY_PATH=/epassh/gateway
EPASSH_PAM_SOCKET=/run/epassh/pam.sock
EPASSH_DB_PATH=/var/lib/epassh/epassh.db
EPASSH_LOG_FILE=/var/log/epassh/epassh.log

EPASS_ATTESTATION_MODE=$attestMode
ANTI_QCP=$antiQcp
EPASSH_ALLOW_OPEN_REGISTRATION=true
EPASS_ALLOW_EXPIRED_PASSPORTS=$allowExpired

EPASS_PASSPORT_LOOKUP_KEY=$lookupKey
EPASS_FIELD_ENCRYPTION_KEY=$(Get-Val "EPASS_FIELD_ENCRYPTION_KEY")
EPASS_FIELD_ENCRYPTION_SALT=$(Get-Val "EPASS_FIELD_ENCRYPTION_SALT")

EPASS_SDK_API_KEY_HASH=$(Get-Val "EPASS_SDK_API_KEY_HASH")
EPASS_SDK_PLATFORM=$(Get-Val "EPASS_SDK_PLATFORM" "android")
EPASS_SDK_PACKAGE_NAME=$(Get-Val "EPASS_SDK_PACKAGE_NAME")
EPASS_SDK_CERT_HASH=$(Get-Val "EPASS_SDK_CERT_HASH")
EPASS_SDK_LABEL="ePassh SSH"
EPASS_SDK_BACKEND_URL=https://epassauthenticator.com

EPASS_ATTESTATION_SIGNING_PUBLIC_B64=$(Get-Val "EPASS_ATTESTATION_SIGNING_PUBLIC_B64")
EPASS_ATTESTATION_PACKAGE_NAME=$(Get-Val "EPASS_ATTESTATION_PACKAGE_NAME")
"@

[System.IO.File]::WriteAllText($OutEnv, ($envContent -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))

$cfgObj = [ordered]@{
    listen_addr = "0.0.0.0:8443"
    public_url = $PublicURL
    gateway_path = "/epassh/gateway"
    pam_socket_path = "/run/epassh/pam.sock"
    db_path = "/var/lib/epassh/epassh.db"
    log_file = "/var/log/epassh/epassh.log"
    anti_qcp = ($antiQcp -eq "true" -or $antiQcp -eq "1")
    attestation_mode = $attestMode
    allow_open_registration = $true
    allow_expired_passports = ($allowExpired -eq "true" -or $allowExpired -eq "1")
    session_ttl_seconds = 43200
    challenge_ttl_seconds = 300
    handoff_ttl_seconds = 30
    sdk_platform = (Get-Val "EPASS_SDK_PLATFORM" "android")
    sdk_label = "ePassh SSH"
    sdk_backend_url = "https://epassauthenticator.com"
}
$cfgJson = $cfgObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($OutConfig, ($cfgJson -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))

Write-Host "Synced non-secret structure to $OutConfig and environment secrets to $OutEnv"
