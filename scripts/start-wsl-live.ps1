param(
    [int]$SshPort = 2222,
    [int]$HttpPort = 8443,
    [string]$WslDistro = "Ubuntu-D"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$TunnelLog = Join-Path $env:TEMP ("epassh-live-tunnel-{0}-{1}.log" -f $PID, (Get-Date -Format "yyyyMMddHHmmss"))

# Stop any orphaned quick-tunnel cloudflared processes left over from previous runs
Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*epassh-live-tunnel*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

Write-Host "=== 1. Keeping WSL $WslDistro active & starting SSH/epasshd without .deb ==="
$wslKeepAlive = Start-Process -FilePath "wsl.exe" -ArgumentList "-d $WslDistro -- bash -c `"while true; do sleep 60; done`"" -WindowStyle Hidden -PassThru
Start-Sleep -Seconds 1

$wslIP = ((wsl -d $WslDistro -- hostname -I) | Out-String).Trim().Split()[0]
if (-not $wslIP) {
    if ($wslKeepAlive -and -not $wslKeepAlive.HasExited) { $wslKeepAlive.Kill() }
    throw "Could not resolve WSL IP for $WslDistro"
}
Write-Host "WSL IP: $wslIP"

Write-Host "=== 2. Starting Cloudflare Quick Tunnel -> http://${wslIP}:${HttpPort} ==="
$tunnelProc = Start-Process -FilePath "cloudflared.exe" `
    -ArgumentList "tunnel --no-autoupdate --url http://${wslIP}:${HttpPort} --logfile `"$TunnelLog`" --loglevel info" `
    -WindowStyle Hidden -PassThru

$publicUrl = $null
for ($i = 0; $i -lt 45; $i++) {
    if ($tunnelProc.HasExited) {
        throw "cloudflared exited unexpectedly (code $($tunnelProc.ExitCode))"
    }
    if (Test-Path $TunnelLog) {
        $match = @(Select-String -Path $TunnelLog -Pattern "https://[a-z0-9-]+\.trycloudflare\.com" -ErrorAction SilentlyContinue)
        if ($match.Count -gt 0) {
            $publicUrl = $match[-1].Matches[0].Value
            break
        }
    }
    Start-Sleep -Milliseconds 500
}

if (-not $publicUrl) {
    if ($tunnelProc -and -not $tunnelProc.HasExited) { $tunnelProc.Kill() }
    if ($wslKeepAlive -and -not $wslKeepAlive.HasExited) { $wslKeepAlive.Kill() }
    throw "Timed out waiting for trycloudflare.com URL (see $TunnelLog)"
}
Write-Host "Public Tunnel URL: $publicUrl"

Write-Host "=== 3. Updating EPASSH_PUBLIC_URL & linking /mnt/d/epassh configs into WSL ==="
$envFile = Join-Path $Root ".env"
$cfgFile = Join-Path $Root "config\epassh.json"
if (!(Test-Path $envFile) -or !(Test-Path $cfgFile)) {
    powershell -ExecutionPolicy Bypass -File (Join-Path $Root "scripts\sync-env-from-laravel.ps1") -PublicURL $publicUrl
} else {
    $c = [System.IO.File]::ReadAllText($envFile)
    if ($c -match '(?m)^EPASSH_PUBLIC_URL=') {
        $c = $c -replace '(?m)^EPASSH_PUBLIC_URL=.*$', "EPASSH_PUBLIC_URL=$publicUrl"
    } else {
        $c = "EPASSH_PUBLIC_URL=$publicUrl`n" + $c
    }
    [System.IO.File]::WriteAllText($envFile, $c, (New-Object System.Text.UTF8Encoding($false)))
}

$wslBoot = @"
set -euo pipefail
sudo mkdir -p /etc/epassh /var/lib/epassh /var/log/epassh /run/epassh /run/sshd
sudo chmod 0750 /etc/epassh /var/lib/epassh /var/log/epassh
sudo chmod 0755 /run/epassh /run/sshd

sudo ln -sfn /mnt/d/epassh/.env /etc/epassh/.env
sudo ln -sfn /mnt/d/epassh/config/epassh.json /etc/epassh/epassh.json

sudo pkill -x epasshd 2>/dev/null || true
if [ -f /tmp/epassh-live-sshd.pid ]; then
  sudo kill "`$(cat /tmp/epassh-live-sshd.pid)" 2>/dev/null || true
fi
sudo rm -f /run/epassh/pam.sock /tmp/epassh-live-sshd.pid
sleep 0.2

sudo /mnt/d/epassh/dist/linux-amd64/epassh-server enable --no-reload
cat <<'PAM' | sudo tee /etc/pam.d/sshd >/dev/null
auth required /mnt/d/epassh/pam/pam_epassh.so socket=/run/epassh/pam.sock debug
@include common-account
@include common-session
PAM

HOST_GW_IP=`$(ip route show default | awk 'NR==1{print `$3}')
sudo nohup env "EPASS_ATTESTATION_TRUSTED_PROXIES=`${HOST_GW_IP}" /mnt/d/epassh/dist/linux-amd64/epasshd --config /etc/epassh/epassh.json --env /etc/epassh/.env > /tmp/epassh-live-epasshd.log 2>&1 < /dev/null &
for i in `$(seq 1 30); do
  if sudo test -S /run/epassh/pam.sock && curl -sf "http://127.0.0.1:${HttpPort}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

sudo /usr/sbin/sshd -t -f /etc/ssh/sshd_config -o Port=${SshPort}
sudo nohup /usr/sbin/sshd -D -e -p ${SshPort} -o PidFile=/tmp/epassh-live-sshd.pid > /tmp/epassh-live-sshd.log 2>&1 < /dev/null &
for i in `$(seq 1 30); do
  if ss -tln | grep -q ":${SshPort} "; then
    break
  fi
  sleep 0.2
done
"@
$bootPath = Join-Path $Root ".live_boot.sh"
[System.IO.File]::WriteAllText($bootPath, ($wslBoot -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
try {
    wsl -d $WslDistro -- bash /mnt/d/epassh/.live_boot.sh
    if ($LASTEXITCODE -ne 0) { throw "Failed booting WSL epasshd/sshd" }
}
finally {
    Remove-Item $bootPath -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "=====================================================================" -ForegroundColor Green
Write-Host " LIVE ePassh WSL + Cloudflare Tunnel READY! (Keep this window open)" -ForegroundColor Green
Write-Host "=====================================================================" -ForegroundColor Green
Write-Host "Public Gateway: $publicUrl"
Write-Host "SSH Target:     ghaza@${wslIP} (port $SshPort)"
Write-Host ""
Write-Host "In ANOTHER cmd.exe window, run:" -ForegroundColor Cyan
Write-Host "  cd /d D:\epassh"
Write-Host "  go run ./cmd/epassh -registerpassport -p $SshPort ghaza@${wslIP}"
Write-Host "  go run ./cmd/epassh --login -p $SshPort ghaza@${wslIP}"
Write-Host ""
Write-Host "Press Ctrl+C in this window when done testing to cleanly stop tunnel & daemons."

try {
    while (-not $tunnelProc.HasExited -and -not $wslKeepAlive.HasExited) {
        Start-Sleep -Seconds 2
    }
}
finally {
    Write-Host "`nCleaning up tunnel and WSL daemons..."
    if ($tunnelProc -and -not $tunnelProc.HasExited) { $tunnelProc.Kill() }
    Remove-Item $TunnelLog -Force -ErrorAction SilentlyContinue
    wsl -d $WslDistro -- bash -c "sudo pkill -x epasshd 2>/dev/null || true; if [ -f /tmp/epassh-live-sshd.pid ]; then sudo kill `$(cat /tmp/epassh-live-sshd.pid) 2>/dev/null || true; fi"
    if ($wslKeepAlive -and -not $wslKeepAlive.HasExited) { $wslKeepAlive.Kill() }
}
