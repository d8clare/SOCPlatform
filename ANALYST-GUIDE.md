# SOC Platform - Analyst Guide

Quick-reference guide for SOC analysts using the platform day-to-day.

---

## Your First Login

1. Get your credentials from the SOC Admin (username + temporary password)
2. Open the platform URL in your browser and sign in
3. **Enable MFA** — Settings > Security > MFA > Enable — scan the QR code with Google Authenticator or Authy
4. First login shows a network mode selector — choose **Offline** if your server has no internet

---

## Navigation

| Tab | Purpose |
|-----|---------|
| **Analytics** | Home page — stats, charts, SLA alerts, customisable layout |
| **Cases** | Create, investigate, and close cases |
| **Playbook Library** | Browse and launch 33 IR playbooks |
| **Playbook Editor** | Create, edit, clone, import/export custom playbooks |
| **Detection Library** | 48 SIEM detection rules with investigation workflows |
| **Audit Log** | Full audit trail of all platform activity |
| **Settings** | MFA, theme |

---

## Responding to an Incident

### Option A — You know which playbook to use
1. Go to **Cases** > click **+ New Case** > select **From Playbook**
2. Search for the playbook (e.g., "Ransomware", "Phishing", "MFA Fatigue")
3. Fill in the case title, severity, and analyst > click **Create**
4. Follow the step-by-step guided response — each step has a checklist, decision question, and runbook commands

### Option B — You're not sure which playbook fits
1. Go to **Playbook Library** > click **Help me choose**
2. Answer the triage questions (what you observed, affected assets, suspected threat actor, impact)
3. The recommender shows the best-matching playbooks with confidence scores
4. Click **Launch case** on the top match

### Option C — You have a SIEM alert
1. Go to **Detection Library** > find the matching rule
2. Click **Open Case** — the case is pre-populated with MITRE mapping and investigation steps

### Option D — Blank case (no playbook)
1. **Cases** > **+ New Case** > **Blank Case**
2. Select the incident category — tasks, severity, TLP, and MITRE mapping auto-populate from templates

---

## During an Investigation

| What you need to do | Where to do it |
|---------------------|----------------|
| Follow playbook steps | Case detail > Playbook Runner (step-by-step with checklists) |
| Ask the AI for help | Case detail > purple chat button (bottom-right) > IR Copilot |
| Add an IOC | Case detail > IOCs panel > select type > enter value > **Add** |
| Enrich an IOC | Click **Enrich** next to any IOC (queries VirusTotal + AbuseIPDB) |
| Add investigation notes | Case detail > Notes panel > type and click **Add Note** |
| Upload evidence | Case detail > Evidence & Files panel > drag-drop or click to browse |
| Add affected assets | Case detail > Affected Assets panel > hostname, IP, type, criticality |
| Record a timeline entry | Case detail > Timeline panel > enter date, time, and action > **Log** |
| Change case status | Case detail > Status dropdown |
| View checklist progress | Case detail > right sidebar > Checklist Progress panel |
| View the investigation map | Case detail > scroll to Investigation Map — click nodes to see details |
| Export a case report | Case detail > **Export Report** button (opens printable HTML) |

---

## IR Copilot (AI Assistant)

The purple chat button in the bottom-right corner of any case opens the IR Copilot — an AI-powered investigation assistant.

### What it can do
- Analyse your IOCs using enrichment data from VirusTotal and AbuseIPDB
- Suggest containment and eradication steps
- Recommend next investigation actions
- Identify what you might be missing
- Write executive summaries for reports
- Draft case closure fields (resolution, root cause, lessons learned)

### How to use it
1. Open any case and click the **purple chat button**
2. Use the **quick action buttons** or type your own question
3. The AI sees your full case: IOCs, notes, timeline, tasks, assets, playbook step, and MITRE mapping
4. Unenriched IOCs are **automatically enriched** before the AI responds
5. Click **Copy** on any AI response to paste it into notes or tickets

### Quick actions
- **Analyze IOCs** — reviews all IOCs with enrichment data and assesses threat level
- **Suggest containment** — recommends immediate containment actions
- **What am I missing?** — identifies investigation gaps
- **Write executive summary** — generates a CISO-ready summary
- **Next steps** — suggests the next 3 investigation actions

### Privacy
- Internal IPs and hostnames are **automatically sanitised** before being sent to the AI
- Your admin configures which IP ranges and domains are considered internal
- External IOCs (public IPs, domains, hashes) are sent as-is for analysis
- Chat history is stored per case and can be cleared anytime

---

## IOC Types

| Type | Example |
|------|---------|
| IP | `192.168.1.50` |
| Domain | `evil-domain.com` |
| Hash | `a1b2c3d4e5f6...` (MD5, SHA-1, SHA-256) |
| URL | `https://evil-domain.com/payload` |
| Email | `attacker@evil.com` |
| File | `malware.exe` |
| CIDR | `10.0.0.0/24` |
| Registry Key | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\backdoor` |
| Mutex | `Global\EvilMutex` |
| Process Name | `svchost_fake.exe` |
| User-Agent | `Mozilla/5.0 (compatible; EvilBot/1.0)` |

### IOC Enrichment
Click **Enrich** next to any IOC to query:
- **VirusTotal** — detection ratio, verdict (MALICIOUS / SUSPICIOUS / CLEAN), link to full report
- **AbuseIPDB** — abuse confidence score, report count, country, ISP

Results are colour-coded: red = malicious, amber = suspicious, green = clean.

### Editing IOCs
Click the pencil icon on any IOC to edit its type or value. Validation runs on save (e.g., IP format, domain format, hash length). Enrichment data is cleared when a value changes.

### Bulk Import
Expand **Bulk import** under the IOC input to paste multiple IOCs (one per line). Types are auto-detected and duplicates are skipped.

---

## Affected Assets

Supported asset types:
- **Server**, **Workstation**, **Network Device**, **Cloud Instance**, **Database**
- **Email Account** — enter the email address in the hostname field
- **User Account** — enter the username or UPN
- **Mobile Device** — enter device name and IMEI/serial
- **Other**

Each asset has a criticality level: Critical, High, Medium, Low.

---

## Runbook Commands

Many playbook steps include ready-to-use terminal commands. Look for the **Runbook Commands** section on each step.

- Click the section header to expand/collapse
- Use the **All / Windows / Linux** buttons to filter by OS
- Click **Copy** on any command to copy it to your clipboard

---

## Timeline

The timeline panel is for **your investigation notes** — actions taken, findings, and events you want to record with timestamps. System actions (playbook decisions, checklist changes) are tracked separately in the audit log and playbook history.

---

## Case Status Flow

```
new > triage > investigating > contained > eradicated > recovered > closed
```

You can move forward or backward. Once a case is **closed**, it becomes read-only — reopen it first to make changes.

---

## Closing a Case

When you're ready to close:
1. Click **Close Case with Classification** (at the bottom of the playbook runner or case detail)
2. Select classification: **True Positive**, **False Positive**, or **Benign Positive**
3. Fill in resolution summary (required), root cause, and lessons learned
4. Click **AI Draft** to have the AI generate these fields based on your investigation
5. Review the AI draft and edit as needed, then click **Close Case**

---

## Executive Summary

At the end of a playbook (or on any case), the **Executive Summary** field appears. This text is included at the top of exported reports.

- Write it manually, or click **AI Draft** to generate a CISO-ready summary
- The AI uses your full case data: IOCs, enrichment, notes, timeline, assets, and playbook decisions
- Always review and edit the AI draft before exporting

---

## Case Export

Click **Export Report** on any case to generate a professional HTML report. Save as PDF via your browser's Print dialog (Ctrl+P). The report includes:

- Case metadata (ID, title, severity, TLP, status, classification)
- Executive summary
- Playbook decision path with phase context
- Completed checklists with checked/unchecked status
- Defanged IOCs with enrichment results
- MITRE ATT&CK mapping
- Affected assets
- Evidence chain of custody
- Timeline
- Tasks with completion status
- Investigation notes
- Related cases
- Attachments (images rendered full-width)
- Post-incident analysis (root cause, lessons learned)

---

## SLA Tracking

Each case has a colour-coded SLA progress bar:
- **Green** — on track
- **Amber** — warning (80% of SLA elapsed)
- **Red** — SLA breached

Default SLA thresholds (configurable by Admin):

| Severity | SLA Target |
|----------|-----------|
| Critical | 1 hour |
| High | 4 hours |
| Medium | 24 hours |
| Low | 72 hours |

---

## Playbook Library

### Built-in Playbooks (33)

Ransomware, Phishing/BEC, DDoS, Insider Threat, Data Breach, AD Compromise, Web Application Attack, Cloud Compromise, Malware/Trojan/RAT, Credential Attack, Network Intrusion, Zero Day, Supply Chain, APT/Nation-State, Cryptojacking, Social Engineering/Vishing, DNS Hijacking, Vulnerability Response, Physical Security, Mobile Compromise, BEC/Wire Fraud, MFA Fatigue, Token Theft/AiTM, OAuth Consent Abuse, DLP/Data Exfiltration, Service Account/API Key Compromise, Container/Kubernetes, CI/CD Pipeline, Infostealer, LOLBins Attack, Kerberoasting, Golden Ticket/DCSync, Alert Triage & Routing.

### Training Mode

Test any playbook without creating a real case:
1. Go to **Playbook Library**
2. Click **Training** on any playbook card
3. Walk through the steps — no data is saved

---

## Analytics Dashboard

The Analytics tab shows SOC metrics and charts:

- **Stats cards** — Total, Open, Closed, Avg MTTR, Avg MTTA, SLA Rate, FP Rate, IOCs
- **6 charts** — Category breakdown, Severity, Volume trend, MTTR by category, ATT&CK frequency, Status
- **3 tables** — Analyst performance, Top IOCs, SLA compliance
- **Period filter** — 7 days / 30 days / 90 days / All time
- **Drill-down** — click chart segments to filter the case list
- **Customise** — toggle widgets on/off, drag to reorder, quick presets

---

## Tips

- **Dark/Light/Sepia themes** — click the moon/sun icon in the sidebar
- **Closed cases are read-only** — reopen a case to add notes, timeline entries, or make edits
- **Investigation Map** — the visual node map on case detail shows your path through the playbook
- **Playbook Recommender** — "Help me choose" in the Playbook Library ranks the best-fit playbook
- **Case filters persist** — your search and filter selections stay when you navigate away and come back
- **Description auto-saves** — the case description saves automatically when you click away
- **Session warning** — you'll get a notification 5 minutes before your session expires

---

## Account Lockout

If you enter the wrong password 5 times, your account is locked for 15 minutes. Contact your Admin to unlock it earlier (User Management > Accounts > Unlock).

---

## Getting Help

Contact your SOC Admin for:
- Password resets
- MFA resets (if locked out of your authenticator)
- Account unlocks
- Adding new team members
- Configuring SLA thresholds, IOC enrichment, or the IR Copilot
