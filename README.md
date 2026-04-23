# SOC Playbook Platform

A self-hosted Incident Response platform for SOC teams. Case management, guided IR playbooks, IOC enrichment, SIEM detection rules, an AI-powered investigation copilot, and analytics — in a single deployable package.

**Version 3.0** | Node.js v22+ | Zero external dependencies

---

## Why This Platform

- **Guided response, not guesswork** — 33 IR playbooks walk analysts through every step with checklists, decision trees, and copy-paste runbook commands
- **AI-powered investigation** — IR Copilot analyses IOCs, suggests containment, drafts executive summaries, and identifies investigation gaps
- **Deploy in minutes** — single zip file, two commands, no Docker or external database
- **Air-gap ready** — works fully offline on isolated networks

---

## Quick Start

```bash
npm install
npm start
```

Open **http://localhost:3000** | Username: `admin` | Password: printed in the console

---

## What's Inside

| Capability | Details |
|------------|---------|
| **Case Management** | Full lifecycle (7 statuses), SLA tracking, bulk operations, MITRE ATT&CK mapping, professional HTML/PDF reports |
| **IR Playbooks** | 33 playbooks, 359 runbook commands (Windows + Linux), playbook recommender, training mode |
| **IR Copilot** | LLM chat on every case (Gemini/Claude/OpenAI), auto-IOC enrichment, internal IP sanitisation, AI-drafted summaries |
| **Detection Library** | 48 SIEM rules mapped to MITRE ATT&CK, custom rule builder, detection analytics |
| **IOC Enrichment** | VirusTotal + AbuseIPDB, 11 IOC types, bulk import, inline editing with validation |
| **Analytics** | 10 dashboard widgets, period filters, chart drill-downs, analyst performance metrics |
| **Security** | TOTP MFA, AES-256-GCM encrypted secrets, HMAC-SHA256 audit chain, scrypt passwords, RBAC (Admin/Analyst/Read-Only) |

---

## Documentation

| Document | Audience | Description |
|----------|----------|-------------|
| [DEPLOYMENT-GUIDE.md](DEPLOYMENT-GUIDE.md) | IT / Admins | Production deployment, Windows service (NSSM), HTTPS, backup, configuration, IR Copilot setup, troubleshooting |
| [ANALYST-GUIDE.md](ANALYST-GUIDE.md) | SOC Analysts | Day-to-day usage, incident response workflows, IR Copilot, IOC management, case export |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Developers / Evaluators | Technical architecture, security model, API reference, data model, file structure |

---

## IR Copilot

The platform includes an AI investigation assistant that analysts can use directly from any case.

**What it does:**
- Analyses IOCs using VirusTotal and AbuseIPDB enrichment data
- Suggests containment and eradication steps based on NIST SP 800-61
- Identifies investigation gaps ("What am I missing?")
- Drafts executive summaries and case closure fields
- Sees the full case context: IOCs, notes, timeline, tasks, assets, MITRE mapping, playbook step

**Privacy:** Internal IPs and hostnames are automatically replaced with placeholders before sending to the LLM. The AI never sees your internal network details.

**Providers:** Gemini (cheapest at ~$0.0003/message), Claude (Anthropic), or OpenAI.

Setup: Settings > Integrations > IR Copilot > select provider + paste API key > Test Connection.

---

## Playbooks

33 built-in playbooks covering:

Ransomware, Phishing/BEC, DDoS, Insider Threat, Data Breach, AD Compromise, Web Application Attack, Cloud Compromise, Malware/Trojan/RAT, Credential Attack, Network Intrusion, Zero Day, Supply Chain, APT/Nation-State, Cryptojacking, Social Engineering, DNS Hijacking, Vulnerability Response, Physical Security, Mobile Compromise, BEC/Wire Fraud, MFA Fatigue, Token Theft/AiTM, OAuth Consent Abuse, DLP/Data Exfiltration, Service Account Compromise, Container/Kubernetes, CI/CD Pipeline, Infostealer, LOLBins, Kerberoasting, Golden Ticket/DCSync, Alert Triage & Routing.

Each playbook includes: phase-based flow, checklists, decision branches, runbook commands (Windows + Linux), info boxes, and post-incident review.

---

## Requirements

| Requirement | Minimum |
|-------------|---------|
| Node.js | v22+ |
| npm | any recent |

No Docker. No external database. No compilation. SQLite is built into Node.js v22+.

---

## Production Deployment

See [DEPLOYMENT-GUIDE.md](DEPLOYMENT-GUIDE.md) for full instructions. Summary:

```bash
# 1. Install
npm install

# 2. Set environment variables
export ENCRYPTION_KEY="your-random-key"
export SOC_PASSWORD="YourStr0ng!Pass"
export HOST="0.0.0.0"
export NODE_ENV="production"

# 3. Start
node --experimental-sqlite server.js
```

For Windows Service (NSSM), systemd, PM2, and HTTPS setup — see the deployment guide.

---

## License

Internal use. See LICENSE file if included.
