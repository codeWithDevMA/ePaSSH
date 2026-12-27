# ePassh — Out-of-Band Passport Authentication for OpenSSH

`epassh` brings the `ePass-package` zero-knowledge QR authentication flow to SSH without modifying `/usr/sbin/sshd`, `/usr/bin/ssh`, `/etc/ssh/sshd_config`, `ssh-agent`, or `SSH_ASKPASS`.

## Architecture

1. **Untouched OpenSSH (`ssh` / `sshd`)**:
   - The client `epassh` spawns your OS's native `ssh` binary inside a PTY/ConPTY with `-o IdentityAgent=none` and cleared `SSH_AUTH_SOCK`/`SSH_ASKPASS`.
   - Server integration uses `pam_epassh.so` plus `/etc/ssh/sshd_config.d/99-epassh.conf` (`UsePAM yes`, `KbdInteractiveAuthentication yes`), so OpenSSH updates cleanly (`apt upgrade openssh-server`) without breaking `sshd -t`.
   - Toggle anytime with `sudo epassh-server enable` / `sudo epassh-server disable` (no invalid keywords in `/etc/ssh/sshd_config`).
2. **Zero-Knowledge Terminal (Web Parity — Zero Enter Between QR1 & QR2)**:
   - Just like `epass-auth.js` in the browser, `epassh` renders **QR1**, auto-polls over HTTPS, immediately renders **QR2** (with `remote_fetch_v1` when `ANTI_QCP=true`) **without extra Enter keypresses**, and submits only a short-lived one-time `handoff_token` to SSH.
   - Passport payloads travel **phone -> server** out-of-band and are stored in an encrypted local datastore using AES-256-GCM DEK/KEK field encryption + HMAC-SHA256 lookups (**no Bloom filter**).
3. **Strict Single-Account Registration (`1 Passport <-> 1 SSH Account`)**:
   - One passport cannot register multiple SSH accounts, and a taken SSH username cannot be overwritten by another registration.
   - `epassh deleteAccount` strictly requires an active logged-in session + biometric passport confirmation.

## Commands

```bash
# Interactive terminal menu (shows 1 Login, 2 Register, 3 Update — zero silent defaulting)
epassh ubuntu@your-server.com

# Explicit login for automation / GitHub Actions CI (no interactive prompt)
epassh --login ubuntu@your-server.com "./deploy.sh"
epassh logout --host your-server.com

# Or auto-revoke session token on exit (even if remote command fails):
epassh --login --logout ubuntu@your-server.com "./deploy.sh"

# Account & Passport commands (discovers gateway via SSH user@host)
epassh -registerpassport ubuntu@your-server.com --invite <token>
epassh ci-token          ubuntu@your-server.com   # issues EPASSH_TOKEN for CI (never stored on laptop)
epassh -updatepassport   ubuntu@your-server.com
epassh deleteAccount     [--host your-server.com]   # must be logged in
epassh status            [--host your-server.com]
epassh logout            [--host your-server.com] [--all]
```

## GitHub Actions Auto-Deployment Example

Generate a CI token once (`epassh ci-token deploy@ssh.example.com`) and store it in GitHub Secrets as `EPASSH_TOKEN` (nothing is saved on your laptop):

```yaml
- name: Deploy over ePassh (reuses EPASSH_TOKEN; falls back to QR if expired/revoked)
  env:
    EPASSH_TOKEN: ${{ secrets.EPASSH_TOKEN }}
  run: |
    epassh --login -o StrictHostKeyChecking=accept-new deploy@ssh.example.com "./deploy.sh"
```

*(Pass `--logout` if a workflow should revoke `EPASSH_TOKEN` immediately on exit, or run `epassh logout` anytime to force a fresh QR scan.)*

## Server Setup (Ubuntu / Debian / RHEL)

```bash
sudo bash packaging/install-server.sh
sudo epassh-server invite --user ubuntu
sudo epassh-server enable
# Reset datastore (only allowed inside an active logged-in ePassh session):
sudo epassh-server fresh --seed-user ubuntu --yes
```

Configure `/etc/epassh/.env` (Laravel-style `.env`) and `/etc/epassh/epassh.json` (`EPASSH_PUBLIC_URL`, `ANTI_QCP`, `EPASS_ATTESTATION_MODE`, `EPASSH_LOG_FILE`, `EPASS_SDK_*`). Inspect structured logs with `sudo epassh-server logs`.

### Offboarding & Emergency Datastore Wipe (e.g., Former CEO / Departed Admin)

1. **Wipe the DB over an active SSH session (when an authorized admin can still log in via ePassh):**

   ```bash
   # Connect to the server over SSH:
   epassh --login <admin>@your-server.com

   # Option A — Wipe the entire datastore (all users, mappings, invites, and active sessions)
   # and optionally seed a single-use invite for the replacement SSH user:
   sudo epassh-server fresh --seed-user <new_ssh_user> --yes

   # Option B — Remove only the departed person without wiping other accounts:
   sudo epassh-server users
   sudo epassh-server delete --uuid <epass_uuid>
   ```

   *(By design, `epassh-server fresh` requires an active logged-in ePassh session in `epass_sessions` so an unauthenticated local process cannot wipe the datastore.)*

2. **Break-glass console wipe (if the departed CEO was the only registered user and no ePassh session can log in):**

   From the server's cloud/serial recovery console (as root / sudo):

   ```bash
   sudo bash -c 'pkill -x epasshd || true; rm -f /var/lib/epassh/epassh.db*'
   sudo epassh-server restart
   sudo epassh-server users   # should print: No registered ePassh users.
   sudo epassh-server invite --user <new_ssh_user>
   ```

   Then register the replacement passport from a workstation with `epassh -registerpassport <new_ssh_user>@your-server.com --invite <token>`.

## Demo Notes
- **CSCA Bypass** (`internal/evidence/verifier.go:127`): Some countries do not share their CSCA certificate. We allow them here only for demo and testing. Turn this off in production.
- **Missing DG15 / DG14** (`internal/evidence/verifier.go:157`): Some countries do not put DG15 or DG14 inside their passport chip. Accepting them checks if the data is changed, but cannot prove the chip is not copied.
- **Splitting Host & Central Later**: Today both run in one server through `boundary.Courier` (`internal/boundary/boundary.go`) using `LocalCourier`. To split later, replace `LocalCourier` with an HTTP courier while keeping DB access and crypto/SOD/CSCA verification exclusively on the Host.

## Multi-Platform Build (Windows, Linux, macOS)

```powershell
.\scripts\build-all.ps1
```

## Windows Installer Release

The Windows client is built with `CGO_ENABLED=0`, so the installer does not need a Go runtime or project DLLs. The client intentionally uses the Windows OpenSSH client (`ssh.exe`) through the native Windows ConPTY API. The installer checks that `ssh.exe` is already on `PATH` and stops with an explicit error when it is not available; it does not copy Windows system binaries or silently choose another SSH executable.

Compile one architecture by supplying every release input explicitly. The existing machine-local Inno Setup compiler used by the release example is `D:\InnoSetup\ISCC.exe`:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-windows-release.ps1 `
  -Architecture amd64 `
  -Version 0.1.0 `
  -InnoSetupCompiler D:\InnoSetup\ISCC.exe
```

The installer is written to `dist\installer\amd64\`. Use `-Architecture arm64` to build the native Arm64 package. Setup adds its exact machine installation directory to the system `PATH`, refreshes the Windows environment for newly launched applications, and creates `ePassh` and `Uninstall ePassh` Start-menu shortcuts. The uninstaller removes only that exact PATH entry and restores the original PATH-value presence state without deleting unrelated entries.

Run the elevated integration test after compiling an installer:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\tests\test-windows-installer.ps1 `
  -InstallerPath D:\epassh\dist\installer\amd64\epassh-0.1.0-windows-amd64-setup.exe `
  -InstallDirectory D:\epassh\dist\installer-test\amd64
```

## GitHub Codespaces Demo Setup (Free Cloud Ubuntu)

Because GitHub Codespaces runs containers behind shared NAT without raw inbound port 22, use `cloudflared` for HTTPS (`8443`) and `gh codespace ports forward` for SSH (`2223`, avoiding local WSL `2222`).

1. **Install (or reinstall) inside the Codespace terminal:**

```bash
# Optional clean reinstall:
sudo pkill -x epasshd 2>/dev/null || true
sudo pkill -x sshd 2>/dev/null || true
sudo bash packaging/uninstall-server.sh

sudo bash packaging/install-server.sh

curl -fsSL https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 -o /tmp/cloudflared
chmod +x /tmp/cloudflared
nohup /tmp/cloudflared tunnel --no-autoupdate --url http://127.0.0.1:8443 >/tmp/cf.log 2>&1 &
sleep 4
CF_URL=$(grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' /tmp/cf.log | tail -n 1)
echo "CF_URL=$CF_URL"
```

2. **Configure `/etc/epassh/.env` and start `epasshd` + `sshd` (`2223`):**

Set `EPASSH_PUBLIC_URL=${CF_URL}`, `ANTI_QCP=false`, `EPASSH_ALLOW_OPEN_REGISTRATION=true`, and your `EPASS_SDK_*` values in `/etc/epassh/.env`, then run:

```bash
sudo mkdir -p /run/sshd /run/epassh
sudo nohup /usr/local/bin/epasshd --config /etc/epassh/epassh.json --env /etc/epassh/.env >/tmp/epasshd.log 2>&1 &
sleep 1
curl -sf "${CF_URL}/healthz" && echo ""

sudo /usr/sbin/sshd -t -p 2223
sudo nohup /usr/sbin/sshd -D -e -p 2223 >/tmp/sshd.log 2>&1 &
```

Whenever you edit `/etc/epassh/.env` or `/etc/epassh/epassh.json`, restart `epasshd` in one command (uses `systemctl restart epasshd` on systemd hosts, or restarts the background daemon in containers/Codespaces/WSL):

```bash
sudo epassh-server restart
```
If you are running from a source checkout on a remote server and pulled Go code changes, rebuild and install `epasshd` before restarting:

```bash
go test -count=1 ./internal/protocol/... ./internal/config/...
GOOS=linux GOARCH=amd64 go build -o /tmp/epasshd ./cmd/epasshd
sudo install -m 0755 /tmp/epasshd /usr/local/bin/epasshd
sudo epassh-server restart
```

3. **Forward port `2223` and connect from your laptop:**

```cmd
:: Window 1 (keep open)
gh auth login -s codespace
gh codespace ports forward 2223:2223

:: Window 2
epassh -registerpassport -p 2223 codespace@127.0.0.1
epassh --login -p 2223 codespace@127.0.0.1
epassh ci-token -p 2223 codespace@127.0.0.1
```
