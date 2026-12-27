$ErrorActionPreference = "Stop"

$Root = "D:\epassh"
Set-Location $Root
$env:GOCACHE = Join-Path $Root ".gocache"
$env:GOMODCACHE = Join-Path $Root ".gomodcache"
$env:GOPATH = Join-Path $Root ".gopath"
$env:GOTOOLCHAIN = "local"

Write-Host "=== 1. Rebuilding cross-platform binaries & test phone simulator ==="
& powershell -ExecutionPolicy Bypass -File (Join-Path $Root "scripts\build-all.ps1")
if ($LASTEXITCODE -ne 0) { throw "build-all failed" }

go build -o (Join-Path $Root "scripts\simphone.exe") ./scripts/simphone
if ($LASTEXITCODE -ne 0) { throw "simphone.exe build failed" }
$env:GOOS = "linux"
$env:GOARCH = "amd64"
$env:CGO_ENABLED = "0"
go build -o (Join-Path $Root "scripts\simphone-linux") ./scripts/simphone
if ($LASTEXITCODE -ne 0) { throw "simphone-linux build failed" }
Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue

$EpasshWin = Join-Path $Root "dist\windows-amd64\epassh.exe"
$SimPhone = Join-Path $Root "scripts\simphone.exe"

# Ensure Linux test scripts use LF
Get-ChildItem -Recurse -File "$Root\packaging", "$Root\pam", "$Root\scripts" -Include *.sh,*.c,Makefile,*.conf,*.service | ForEach-Object {
    $c = [System.IO.File]::ReadAllText($_.FullName)
    $lf = $c -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText($_.FullName, $lf, (New-Object System.Text.UTF8Encoding($false)))
}

Write-Host "=== 2. Building pam_epassh.so and .deb package inside WSL Ubuntu-D ==="
wsl -d Ubuntu-D -- bash -lc "cd /mnt/d/epassh && make -C pam clean all && bash packaging/deb/build-deb.sh amd64"
if ($LASTEXITCODE -ne 0) { throw "WSL pam_epassh.so / deb build failed" }

$WslStart = @'
set -euo pipefail
sudo mkdir -p /run/sshd /run/epassh
mkdir -p /tmp/epassh-e2e /tmp/epassh-e2e/home
sudo chmod 0755 /run/epassh /run/sshd
rm -f /tmp/epassh-e2e/* /run/epassh/pam.sock 2>/dev/null || true
touch /tmp/epassh-e2e/running

cp /etc/pam.d/sshd /tmp/epassh-e2e/sshd.pam.orig
cat > /tmp/epassh-e2e/sshd.pam.new <<'PAM'
auth required /mnt/d/epassh/pam/pam_epassh.so socket=/run/epassh/pam.sock debug
@include common-account
@include common-session
PAM
sudo cp /tmp/epassh-e2e/sshd.pam.new /etc/pam.d/sshd

WSL_IP="$(hostname -I | awk '{print $1}')"
echo "${WSL_IP}" > /tmp/epassh-e2e/wsl_ip

/mnt/d/epassh/dist/linux-amd64/epassh-server init \
  --config /tmp/epassh-e2e/epassh.json \
  --env /tmp/epassh-e2e/.env \
  --listen 0.0.0.0:18443 \
  --public-url "http://${WSL_IP}:18443" \
  --db /tmp/epassh-e2e/epassh.db \
  --log-file /tmp/epassh-e2e/epassh.log \
  --pam-socket /run/epassh/pam.sock \
  --allow-open-registration=true \
  --sdk-api-key test-sdk-key \
  --sdk-package io.github.codewithdevma.epassauthenticator \
  --sdk-cert AA:BB:CC:DD

sudo nohup /mnt/d/epassh/dist/linux-amd64/epasshd --config /tmp/epassh-e2e/epassh.json --env /tmp/epassh-e2e/.env > /tmp/epassh-e2e/epasshd.log 2>&1 < /dev/null &
echo $! > /tmp/epassh-e2e/epasshd.pid

for i in $(seq 1 30); do
  if sudo test -S /run/epassh/pam.sock && curl -sf "http://127.0.0.1:18443/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

sudo /usr/sbin/sshd -t \
  -o Port=22222 \
  -o ListenAddress=0.0.0.0 \
  -o UsePAM=yes \
  -o KbdInteractiveAuthentication=yes \
  -o AuthenticationMethods=keyboard-interactive \
  -o PasswordAuthentication=no \
  -o PubkeyAuthentication=no

sudo nohup /usr/sbin/sshd -D -e \
  -o Port=22222 \
  -o ListenAddress=0.0.0.0 \
  -o UsePAM=yes \
  -o KbdInteractiveAuthentication=yes \
  -o AuthenticationMethods=keyboard-interactive \
  -o PasswordAuthentication=no \
  -o PubkeyAuthentication=no \
  -o PidFile=/tmp/epassh-e2e/sshd.pid > /tmp/epassh-e2e/sshd.log 2>&1 < /dev/null &

for i in $(seq 1 30); do
  if ss -tln | grep -q ":22222 "; then
    break
  fi
  sleep 0.2
done

echo "READY WSL_IP=${WSL_IP}"
'@

$WslStop = @'
rm -f /tmp/epassh-e2e/running
if [ -f /tmp/epassh-e2e/sshd.pid ]; then
  sudo kill "$(cat /tmp/epassh-e2e/sshd.pid)" 2>/dev/null || true
fi
sudo pkill -f "/tmp/epassh-e2e/epassh.json" 2>/dev/null || true
if [ -f /tmp/epassh-e2e/sshd.pam.orig ]; then
  sudo cp /tmp/epassh-e2e/sshd.pam.orig /etc/pam.d/sshd
fi
'@

$wslStartPath = Join-Path $Root ".e2e_wsl_start.sh"
$wslStopPath = Join-Path $Root ".e2e_wsl_stop.sh"
[System.IO.File]::WriteAllText($wslStartPath, ($WslStart -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
[System.IO.File]::WriteAllText($wslStopPath, ($WslStop -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))

$tempHome = Join-Path $Root ".e2e_home"
if (Test-Path $tempHome) { Remove-Item -Recurse -Force $tempHome }
New-Item -ItemType Directory -Force -Path $tempHome | Out-Null
$origProfile = $env:USERPROFILE
$env:USERPROFILE = $tempHome

Get-ChildItem "$Root\.e2e_qr_*.jsonl" -ErrorAction SilentlyContinue | Remove-Item -Force
$keepAlive = $null

try {
    Write-Host "=== 3. Starting isolated epasshd + real /usr/sbin/sshd (port 22222) in WSL ==="
    wsl -d Ubuntu-D -- bash /mnt/d/epassh/.e2e_wsl_start.sh
    if ($LASTEXITCODE -ne 0) { throw "Failed starting WSL test daemons" }

    # Keep WSL2 VM active for the duration of the Windows <-> WSL test.
    $keepAlive = Start-Process -FilePath "wsl.exe" -ArgumentList "-d Ubuntu-D -- bash -c `"while [ -f /tmp/epassh-e2e/running ]; do sleep 1; done`"" -NoNewWindow -PassThru
    $wslIP = (wsl -d Ubuntu-D -- cat /tmp/epassh-e2e/wsl_ip).Trim()
    $gw = "http://${wslIP}:18443/epassh/gateway"
    Write-Host "Using WSL gateway: $gw (SSH: ${wslIP}:22222)"

    # Verify Windows can reach healthz
    $health = Invoke-RestMethod -Uri "http://${wslIP}:18443/healthz" -TimeoutSec 5
    if (-not $health.ok) { throw "healthz check failed" }

    # Step 1: epassh -registerpassport (Windows)
    Write-Host "=== 4. Test 1: epassh.exe -registerpassport ==="
    $qrReg = "$Root\.e2e_qr_reg.jsonl"
    $phoneJob = Start-Process -FilePath $SimPhone -ArgumentList "--qr-dump `"$qrReg`" -doc P1234567 -expiry 2035-12-31" -NoNewWindow -PassThru
    $null = $phoneJob.Handle
    & $EpasshWin -registerpassport --server $gw --user ghaza --qr-dump $qrReg
    if ($LASTEXITCODE -ne 0) { throw "registerpassport failed with exit $LASTEXITCODE" }
    $phoneJob.WaitForExit()
    if ($phoneJob.ExitCode -ne 0) { throw "simphone failed on register (code=$($phoneJob.ExitCode))" }

    # Step 1b: Confirm non-interactive epassh without --login fails cleanly (no silent default)
    Write-Host "=== 4b. Verify non-interactive epassh without --login is rejected ==="
    $ErrorActionPreference = "Continue"
    $null = ("" | & $EpasshWin --server $gw -p 22222 "ghaza@${wslIP}" "echo SHOULD_NOT_RUN" 2>&1)
    $noFlagCode = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($noFlagCode -eq 0) { throw "Expected epassh without --login to fail in non-interactive mode" }

    # Step 2: Windows ConPTY + real Windows ssh.exe -> WSL real sshd + pam_epassh.so (--login explicit)
    Write-Host "=== 5. Test 2: Windows epassh.exe --login (ConPTY + native ssh.exe -> WSL sshd + pam_epassh.so) ==="
    $qrWinSSH = "$Root\.e2e_qr_winssh.jsonl"
    $phoneJob = Start-Process -FilePath $SimPhone -ArgumentList "--qr-dump `"$qrWinSSH`" -doc P1234567 -expiry 2035-12-31" -NoNewWindow -PassThru
    $null = $phoneJob.Handle
    $winSshOut = & $EpasshWin --login --server $gw --qr-dump $qrWinSSH -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -p 22222 "ghaza@${wslIP}" "whoami && echo WIN_EPASSH_OK"
    if ($LASTEXITCODE -ne 0) { throw "Windows SSH login failed with exit $LASTEXITCODE" }
    $phoneJob.WaitForExit()
    if ($phoneJob.ExitCode -ne 0) { throw "simphone failed on win ssh (code=$($phoneJob.ExitCode))" }
    $winJoined = ($winSshOut -join "`n")
    Write-Host $winJoined
    if ($winJoined -notmatch "WIN_EPASSH_OK") { throw "Expected WIN_EPASSH_OK in Windows SSH output" }

    # Step 3: Linux PTY + real /usr/bin/ssh -> WSL real sshd + pam_epassh.so + explicit `epassh logout`
    Write-Host "=== 6. Test 3: Linux epassh --login (PTY + /usr/bin/ssh) & epassh logout ==="
    $linScript = @"
set -euo pipefail
rm -f /tmp/epassh-e2e/lin.jsonl
HOME=/tmp/epassh-e2e/home /mnt/d/epassh/dist/linux-amd64/epassh \
  --login \
  --server '${gw}' \
  --qr-dump /tmp/epassh-e2e/lin.jsonl \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  -p 22222 "ghaza@${wslIP}" "whoami && echo LINUX_EPASSH_OK" &
EPID=`$!
/mnt/d/epassh/scripts/simphone-linux --qr-dump /tmp/epassh-e2e/lin.jsonl -doc P1234567 -expiry 2035-12-31
wait "`$EPID"

# Verify standalone epassh logout revokes session cleanly & blocks status / deleteAccount
HOME=/tmp/epassh-e2e/home /mnt/d/epassh/dist/linux-amd64/epassh status --server '${gw}' >/dev/null
HOME=/tmp/epassh-e2e/home /mnt/d/epassh/dist/linux-amd64/epassh logout --server '${gw}'
if HOME=/tmp/epassh-e2e/home /mnt/d/epassh/dist/linux-amd64/epassh status --server '${gw}' >/dev/null 2>&1; then
  echo "ERROR: status still valid after logout" >&2
  exit 1
fi
if HOME=/tmp/epassh-e2e/home /mnt/d/epassh/dist/linux-amd64/epassh deleteAccount --yes --server '${gw}' >/dev/null 2>&1; then
  echo "ERROR: deleteAccount succeeded after logout" >&2
  exit 1
fi
echo "LINUX_LOGOUT_AND_DELETE_GUARD_OK"
"@
    $linScriptPath = Join-Path $Root ".e2e_wsl_lin_client.sh"
    [System.IO.File]::WriteAllText($linScriptPath, ($linScript -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
    $linOut = wsl -d Ubuntu-D -- bash /mnt/d/epassh/.e2e_wsl_lin_client.sh
    $linJoined = ($linOut -join "`n")
    Write-Host $linJoined
    if ($LASTEXITCODE -ne 0 -or ($linJoined -notmatch "LINUX_EPASSH_OK") -or ($linJoined -notmatch "LINUX_LOGOUT_AND_DELETE_GUARD_OK")) { throw "Linux SSH login or logout check failed" }

    # Step 4: epassh -updatepassport (Windows)
    Write-Host "=== 7. Test 4: epassh.exe -updatepassport ==="
    $qrUpd = "$Root\.e2e_qr_upd.jsonl"
    $phoneJob = Start-Process -FilePath $SimPhone -ArgumentList "--qr-dump `"$qrUpd`" -doc P9998887 -expiry 2040-06-01" -NoNewWindow -PassThru
    $null = $phoneJob.Handle
    & $EpasshWin -updatepassport --server $gw --qr-dump $qrUpd
    if ($LASTEXITCODE -ne 0) { throw "updatepassport failed" }
    $phoneJob.WaitForExit()
    if ($phoneJob.ExitCode -ne 0) { throw "simphone failed on update (code=$($phoneJob.ExitCode))" }

    $ErrorActionPreference = "Continue"
    $null = & $EpasshWin status --server $gw 2>&1
    $statusCode = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($statusCode -eq 0) { throw "Expected status to fail after updatepassport revoked session" }

    # Switch /tmp/epassh-e2e/.env to ANTI_QCP=true (ML-KEM-768 + remote_fetch_v1) & EPASS_ATTESTATION_MODE=verified
    Write-Host "=== 8a. Switching .env to ANTI_QCP=true & EPASS_ATTESTATION_MODE=verified (Laravel .env style) ==="
    $qcpRestart = @'
set -euo pipefail
sudo pkill -f "/tmp/epassh-e2e/epassh.json" 2>/dev/null || true
sleep 0.2
sed -i -e 's/^ANTI_QCP=.*/ANTI_QCP=true/' -e 's/^EPASS_ATTESTATION_MODE=.*/EPASS_ATTESTATION_MODE=verified/' /tmp/epassh-e2e/.env
sudo nohup /mnt/d/epassh/dist/linux-amd64/epasshd --config /tmp/epassh-e2e/epassh.json --env /tmp/epassh-e2e/.env > /tmp/epassh-e2e/epasshd-qcp.log 2>&1 < /dev/null &
for i in $(seq 1 30); do
  if sudo test -S /run/epassh/pam.sock && curl -sf "http://127.0.0.1:18443/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
'@
    $qcpRestartPath = Join-Path $Root ".e2e_wsl_qcp.sh"
    [System.IO.File]::WriteAllText($qcpRestartPath, ($qcpRestart -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
    wsl -d Ubuntu-D -- bash /mnt/d/epassh/.e2e_wsl_qcp.sh
    if ($LASTEXITCODE -ne 0) { throw "Failed restarting epasshd with ANTI_QCP=true" }

    # Step 5: CI/Deploy --login --logout (auto-revokes token on exit) under ANTI_QCP=true (ML-KEM-768 + remote_fetch_v1)
    Write-Host "=== 8b. Test 5: --login --logout (ANTI_QCP=true / ML-KEM-768) auto-logout + deleteAccount guard ==="
    $qrAutoLogout = "$Root\.e2e_qr_autologout.jsonl"
    $phoneJob = Start-Process -FilePath $SimPhone -ArgumentList "--qr-dump `"$qrAutoLogout`" -doc P9998887 -expiry 2040-06-01" -NoNewWindow -PassThru
    $null = $phoneJob.Handle
    $reOut = & $EpasshWin --login --logout --server $gw --qr-dump $qrAutoLogout -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -p 22222 "ghaza@${wslIP}" "echo CI_DEPLOY_OK"
    if ($LASTEXITCODE -ne 0 -or (($reOut -join "`n") -notmatch "CI_DEPLOY_OK")) { throw "CI --login --logout deploy failed" }
    $phoneJob.WaitForExit()
    if ($phoneJob.ExitCode -ne 0) { throw "simphone failed on CI deploy (code=$($phoneJob.ExitCode))" }
    $qr1Line = Get-Content $qrAutoLogout -First 1
    if ($qr1Line -notmatch '"anti_qcp":true') { throw "Expected anti_qcp=true in QR1 after .env reload" }
    $qr2Line = (Get-Content $qrAutoLogout | Select-Object -Skip 1 -First 1)
    if ($qr2Line -notmatch '"qr2_transport":"remote_fetch_v1"') { throw "Expected remote_fetch_v1 in QR2 under ANTI_QCP=true" }

    # Confirm session is logged out after --logout and deleteAccount / epassh-server fresh are blocked while logged out
    $ErrorActionPreference = "Continue"
    $null = & $EpasshWin status --server $gw 2>&1
    $postAutoStatus = $LASTEXITCODE
    $null = & $EpasshWin deleteAccount --yes --server $gw 2>&1
    $postAutoDel = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($postAutoStatus -eq 0) { throw "Expected status to fail immediately after --login --logout" }
    if ($postAutoDel -eq 0) { throw "Expected deleteAccount to be rejected while logged out" }

    wsl -d Ubuntu-D -- bash -c "if /mnt/d/epassh/dist/linux-amd64/epassh-server fresh --yes --user ghaza --config /tmp/epassh-e2e/epassh.json >/dev/null 2>&1; then exit 1; fi"
    if ($LASTEXITCODE -ne 0) { throw "Expected epassh-server fresh to be blocked when logged out" }

    # Log in explicitly so active ePassh session enables both epassh-server fresh check and deleteAccount
    Write-Host "=== 8c. Test 6: Fresh --login, epassh-server fresh (on snapshot) & epassh.exe deleteAccount ==="
    $qrReLogin = "$Root\.e2e_qr_relogin.jsonl"
    $phoneJob = Start-Process -FilePath $SimPhone -ArgumentList "--qr-dump `"$qrReLogin`" -doc P9998887 -expiry 2040-06-01" -NoNewWindow -PassThru
    $null = $phoneJob.Handle
    $reOut2 = & $EpasshWin --login --server $gw --qr-dump $qrReLogin -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -p 22222 "ghaza@${wslIP}" "echo RELOGIN_OK"
    if ($LASTEXITCODE -ne 0 -or (($reOut2 -join "`n") -notmatch "RELOGIN_OK")) { throw "Re-login with renewed passport failed" }
    $phoneJob.WaitForExit()
    if ($phoneJob.ExitCode -ne 0) { throw "simphone failed on re-login (code=$($phoneJob.ExitCode))" }

    # Verify epassh-server fresh succeeds inside an active ePassh session (on a snapshot of the live DB/config)
    $freshCheckSh = @'
set -euo pipefail
sudo cp /tmp/epassh-e2e/epassh.db /tmp/epassh-e2e/epassh-snap.db
sudo chown "$(id -u):$(id -g)" /tmp/epassh-e2e/epassh-snap.db
sed 's|/tmp/epassh-e2e/epassh.db|/tmp/epassh-e2e/epassh-snap.db|g' /tmp/epassh-e2e/epassh.json > /tmp/epassh-e2e/epassh-snap.json
OUT=$(EPASSH_DB_PATH=/tmp/epassh-e2e/epassh-snap.db /mnt/d/epassh/dist/linux-amd64/epassh-server fresh --yes --user ghaza --seed-user newceo --config /tmp/epassh-e2e/epassh-snap.json)
echo "$OUT"
echo "$OUT" | grep -qi "Datastore reset complete"
echo "$OUT" | grep -qi "Seeded single-use invite"
if echo "$OUT" | grep -qi "sqlite"; then exit 1; fi
'@
    $freshCheckPath = Join-Path $Root ".e2e_wsl_fresh.sh"
    [System.IO.File]::WriteAllText($freshCheckPath, ($freshCheckSh -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
    wsl -d Ubuntu-D -- bash /mnt/d/epassh/.e2e_wsl_fresh.sh
    if ($LASTEXITCODE -ne 0) { throw "epassh-server fresh live verification failed" }

    $qrDel = "$Root\.e2e_qr_del.jsonl"
    $phoneJob = Start-Process -FilePath $SimPhone -ArgumentList "--qr-dump `"$qrDel`" -doc P9998887 -expiry 2040-06-01" -NoNewWindow -PassThru
    $null = $phoneJob.Handle
    & $EpasshWin deleteAccount --yes --server $gw --qr-dump $qrDel
    if ($LASTEXITCODE -ne 0) { throw "deleteAccount failed" }
    $phoneJob.WaitForExit()
    if ($phoneJob.ExitCode -ne 0) { throw "simphone failed on delete (code=$($phoneJob.ExitCode))" }

    Write-Host "=== 9. Verifying structured log file (/tmp/epassh-e2e/epassh.log) ==="
    wsl -d Ubuntu-D -- sudo tail -n 20 /tmp/epassh-e2e/epassh.log

    Write-Host "`nALL LIVE WINDOWS + LINUX + OPENSSH + PAM E2E TESTS PASSED!"
}
finally {
    $env:USERPROFILE = $origProfile
    Write-Host "=== Cleanup WSL test processes and restoring /etc/pam.d/sshd ==="
    wsl -d Ubuntu-D -- bash /mnt/d/epassh/.e2e_wsl_stop.sh
    if ($keepAlive -and -not $keepAlive.HasExited) {
        $keepAlive.WaitForExit(3000) | Out-Null
        if (-not $keepAlive.HasExited) { $keepAlive.Kill() }
    }
    Remove-Item "$Root\.e2e_wsl_*.sh", "$Root\.e2e_qr_*.jsonl" -Force -ErrorAction SilentlyContinue
    if (Test-Path $tempHome) { Remove-Item -Recurse -Force $tempHome -ErrorAction SilentlyContinue }
}
