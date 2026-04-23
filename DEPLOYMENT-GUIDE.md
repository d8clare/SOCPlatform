# SOC Platform - Deployment & Administration Guide

Complete guide for deploying, configuring, and maintaining the SOC Playbook Platform.

**Version 3.0**

---

## Requirements

| Requirement | Minimum |
|-------------|---------|
| Node.js | **v22 or higher** (required for built-in SQLite) |
| npm | any recent version |
| OS | Windows Server, Windows 10/11, or Linux |

No compilation, Docker, or external database required.

---

## Quick Start (Development / Testing)

```bash
npm install
npm start
```

Open `http://localhost:3000` and log in with username `admin`.

### Where is the password?

| How you started | Where the password is |
|-----------------|----------------------|
| `npm start` (no env var) | Printed in the console and saved to `.soc_initial_password` |
| `SOC_PASSWORD=MyPass npm start` | Whatever you set in the env var |
| **NSSM service** with `SOC_PASSWORD` | Whatever you set in the NSSM Environment tab |
| **NSSM service** without `SOC_PASSWORD` | Read from: `type C:\SOC-Platform\.soc_initial_password` |

**Locked out?** Reset the admin password:
```cmd
node --experimental-sqlite create-admin.js admin YourNewStr0ng!Pass
```

---

## Production Deployment (Step-by-Step)

### 1. Prepare the files (on a machine with internet)

```cmd
cd C:\SOC-Platform
npm install
```

**For air-gapped servers:** download these into the `public/` folder:
- `https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.0/chart.umd.min.js` -> save as `public/chart.min.js`
- `https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js` -> save as `public/qrcode.min.js`

Copy the entire folder (including `node_modules/`) to the server.

### 2. Generate an encryption key

Run in PowerShell:
```powershell
[Convert]::ToBase64String((1..32 | %{[byte](Get-Random -Max 256)}))
```
Save the output for the next step.

### 3. Install as a Windows service (NSSM)

Download NSSM from https://nssm.cc/download, extract, copy `nssm.exe` to the platform folder.

```cmd
cd C:\SOC-Platform
nssm.exe install SOCPlatform
```

Fill in the GUI:

| Tab | Field | Value |
|-----|-------|-------|
| Application | Path | `C:\Program Files\nodejs\node.exe` |
| Application | Startup directory | `C:\SOC-Platform` |
| Application | Arguments | `--experimental-sqlite server.js` |
| Details | Startup type | `Automatic` |
| Environment | Environment variables | `ENCRYPTION_KEY=<key-from-step-2>`<br>`SOC_PASSWORD=YourStr0ng!Pass`<br>`HOST=0.0.0.0`<br>`NODE_ENV=production` |

Click **Install service**.

### 4. Start the service

```cmd
net start SOCPlatform
```

### 5. Open the firewall

```cmd
netsh advfirewall firewall add rule name="SOC Platform" dir=in action=allow protocol=TCP localport=3000
```

### 6. First login

Open `http://SERVER-IP:3000`. Username: `admin`. Password: the value you set in `SOC_PASSWORD`.

---

## Post-Deployment Setup

After first login as admin:

1. **Settings > Security** — enable MFA (scan QR code with Google Authenticator or Authy)
2. **Settings > Integrations > Organisation** — set org name (appears on exported reports)
3. **Settings > About > Network Mode** — set to **Offline** if air-gapped
4. **User Management** — create accounts for each analyst (Admin, Analyst, or Read Only)
5. **Settings > Integrations > IOC Enrichment** — add VirusTotal and AbuseIPDB API keys (optional)
6. **Settings > Integrations > IR Copilot** — select LLM provider and add API key (optional)
7. **Settings > Email Notifications** — configure SMTP for assignment/closure alerts (optional)
8. **Settings > SLA** — adjust SLA thresholds per severity (default: Critical=1h, High=4h, Medium=24h, Low=72h)

---

## Configuration Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `3000` | Port to listen on |
| `HOST` | `127.0.0.1` | Bind address (`0.0.0.0` to expose on network) |
| `DB_FILE` | `./soc_platform.db` | Database file path |
| `SOC_PASSWORD` | *(random)* | Admin password (random if not set, printed to console) |
| `ENCRYPTION_KEY` | *(none)* | Master key for encrypting secrets at rest |
| `SESSION_TTL` | `28800000` | Session duration in ms (default: 8 hours) |
| `CORS_ORIGINS` | `self` | `self` = auto-detect, or comma-separated origins |
| `NODE_ENV` | *(none)* | Set to `production` to enforce mandatory security settings |
| `SMTP_ALLOW_SELFSIGNED` | `false` | Allow self-signed SMTP certs |

**Important:** Set `ENCRYPTION_KEY` in production. Without it, API keys and SMTP passwords are stored unencrypted.

### Production Enforcement (`NODE_ENV=production`)

When `NODE_ENV=production` is set:
- `ENCRYPTION_KEY` is mandatory (server refuses to start without it)
- `SOC_PASSWORD` is mandatory
- `AUTH_ENABLED=false` is rejected
- CORS wildcard (`*`) is rejected

---

## User Roles

| Role | Permissions |
|------|-------------|
| **Admin** | Full access — cases, playbooks, users, team, settings, integrations, audit verification |
| **Analyst** | Create/edit/delete cases and playbooks, run investigations, use IR Copilot, view audit log |
| **Read Only** | View all cases, playbooks, and audit log — no modifications |

---

## IR Copilot Setup

The IR Copilot provides AI-assisted investigation on every case. Configure in **Settings > Integrations > IR Copilot**.

### 1. Choose a provider

| Provider | Model | Cost per message | Free tier |
|----------|-------|-----------------|-----------|
| **Gemini (Google)** | gemini-2.5-flash | ~$0.0003 | 15 req/min |
| Claude (Anthropic) | claude-sonnet-4 | ~$0.01 | $5 credit |
| OpenAI | gpt-4o | ~$0.008 | Requires payment |

Gemini is recommended for cost — a SOC team sending 100 messages/day costs about $0.03/day.

### 2. Get an API key

- **Gemini:** [aistudio.google.com/apikey](https://aistudio.google.com/apikey) — may require billing enabled on the Google Cloud project
- **Claude:** [console.anthropic.com](https://console.anthropic.com) — free $5 credit on signup
- **OpenAI:** [platform.openai.com/api-keys](https://platform.openai.com/api-keys) — requires payment method

### 3. Configure

1. Settings > Integrations > IR Copilot
2. Select the LLM provider from the dropdown
3. Paste the API key and click Save
4. Set **Internal IP Ranges** (default: RFC 1918 — `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16`)
5. Set **Internal Domain Suffix** (e.g., `corp.acme.com`) — hostnames matching this are sanitized

### How sanitization works

Before sending case data to the LLM:
- Internal IPs are replaced with `[INTERNAL-IP-1]`, `[INTERNAL-IP-2]`, etc.
- Internal hostnames are replaced with `[INTERNAL-HOST-1]`, `[INTERNAL-HOST-2]`, etc.
- External IOCs (public IPs, domains, hashes) are sent as-is for analysis
- After the LLM responds, placeholders are mapped back to real values
- The analyst sees real data; the LLM never sees internal network details

---

## IOC Enrichment

Configure API keys via **Settings > Integrations > IOC Enrichment**.

| Source | Free tier | Key URL |
|--------|-----------|---------|
| VirusTotal | 4 req/min | https://www.virustotal.com/gui/my-apikey |
| AbuseIPDB | 1,000 req/day | https://www.abuseipdb.com/account/api |

Keys are encrypted at rest when `ENCRYPTION_KEY` is set.

---

## Email Notifications (SMTP)

Configure via **Settings > Email Notifications**. Notifications fire on case assignment, closure, and SLA breach.

| Provider | Host | Port |
|----------|------|------|
| Gmail | `smtp.gmail.com` | `587` (use App Password) |
| Office 365 | `smtp.office365.com` | `587` |

Each user must have an email set in User Management for notifications to reach them.

---

## HTTPS Setup (nginx)

Config and cert generation scripts are in the `nginx/` folder:

```bash
cd nginx
./generate-certs.sh   # or generate-certs.bat on Windows
```

Includes:
- TLS 1.2+ with strong cipher suites (RSA 4096-bit self-signed certs)
- Content-Security-Policy and Permissions-Policy headers
- Rate limiting: 5 req/min on login, 60 req/min on API
- HTTP-to-HTTPS redirect

---

## Network Mode (Air-Gapped Servers)

**Settings > About > Network Mode**:

| Mode | Behaviour |
|------|-----------|
| **Auto** (default) | Try CDN first, fall back to local files |
| **Online** | Always load from CDN |
| **Offline** | Always load from local files — no CDN attempt |

Set to **Offline** if no internet access. Requires `chart.min.js` and `qrcode.min.js` in `public/`.

---

## Backup

### Manual
```bash
copy soc_platform.db soc_platform_backup.db
```

### Automated (Task Scheduler)
1. Open Task Scheduler > Create Task
2. Trigger: Daily at 2:00 AM
3. Action: Run `C:\SOC-Platform\backup.bat`
4. Run whether user is logged on or not

The backup script restricts file permissions, computes SHA-256 hash, and rotates old backups (keeps last 30).

---

## Running as a Service

### Windows - NSSM (recommended)

```cmd
nssm.exe install SOCPlatform
# Fill in GUI (see Production Deployment above)
net start SOCPlatform
```

**You MUST set `SOC_PASSWORD` in the Environment tab.** NSSM hides the console.

```cmd
net start SOCPlatform       # start
net stop SOCPlatform        # stop
nssm.exe remove SOCPlatform confirm  # uninstall
```

### Linux - systemd

```ini
[Unit]
Description=SOC Playbook Platform
After=network.target

[Service]
Type=simple
User=soc
WorkingDirectory=/opt/soc-platform
ExecStart=/usr/local/bin/node --experimental-sqlite server.js
Environment=ENCRYPTION_KEY=your-key-here
Environment=SOC_PASSWORD=YourStr0ng!Pass
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable soc-platform
sudo systemctl start soc-platform
```

---

## Audit Log

- **Tamper-evident** — HMAC-SHA256 hash chain with integrity verification
- **Comprehensive** — tracks auth, cases, playbooks, settings, users, team, SIEM rules, Copilot usage
- **Visible to all users** — analysts and admins see the full audit trail
- **Filterable** — search, user, action type, date range
- **CSV export** — with truncation warning if >10,000 events
- **Verify Integrity** — admin-only modal showing total/valid/broken entries

---

## Updating the Platform

1. Stop the server (`net stop SOCPlatform`)
2. Back up database: `copy soc_platform.db soc_platform_backup.db`
3. Replace files: `server.js`, `package.json`, `public/index.html`
4. Run `npm install`
5. Start the server — all data preserved in `soc_platform.db`

---

## Recovering Admin Account

```cmd
node --experimental-sqlite create-admin.js admin YourNewStr0ng!Pass
```

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `Cannot find module 'node:sqlite'` | Update Node.js to v22+ |
| `EADDRINUSE :::3000` | `taskkill /F /IM node.exe` then restart |
| Can't log in | See "Where is the password?" above, or reset: `node --experimental-sqlite create-admin.js admin NewPass` |
| Account locked | Wait 15 min, or Admin: User Management > Accounts > Unlock |
| Charts not loading | Hard refresh (Ctrl+Shift+R). If air-gapped, set Network Mode to Offline |
| MFA locked out | Admin: User Management > Accounts > Reset MFA |
| Not accessible from other machines | Set `HOST=0.0.0.0` and open firewall port 3000 |
| NSSM service starts but can't log in | Set `SOC_PASSWORD` in NSSM Environment tab |
| IR Copilot returns "not configured" | Admin: Settings > Integrations > IR Copilot — set provider + API key |
| IR Copilot rate limited | Wait 60 seconds. Gemini free tier: 15 req/min. Consider enabling billing. |

---

## Security Checklist (Production)

- [ ] Set `NODE_ENV=production`
- [ ] Set `ENCRYPTION_KEY` (strong random key)
- [ ] Set `SOC_PASSWORD` (not the auto-generated one)
- [ ] Set `HOST=0.0.0.0` only if network access is needed
- [ ] Enable MFA for all admin accounts
- [ ] Deploy behind nginx with TLS (see HTTPS Setup)
- [ ] Open only port 3000 (or 443 via nginx) in firewall
- [ ] Schedule daily backup via Task Scheduler
- [ ] Verify audit log integrity periodically
- [ ] Review failed login attempts in audit log
- [ ] Do not expose to the internet without TLS and rate limiting
