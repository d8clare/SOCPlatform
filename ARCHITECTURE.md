# SOC Platform - Technical Architecture

Technical reference for developers, security reviewers, and evaluators.

**Version 3.0**

---

## Stack

| Layer | Technology |
|-------|-----------|
| **Backend** | Node.js (v22+) with Express.js |
| **Database** | SQLite via Node.js built-in `node:sqlite` (no external DB) |
| **Frontend** | Single-page application (vanilla JS, no framework, no build step) |
| **Auth** | Session tokens (32-byte hex via `crypto.randomBytes`), header-based (`x-session-token`) |
| **Encryption** | AES-256-GCM for secrets at rest, scrypt for passwords |
| **Audit** | HMAC-SHA256 hash chain with integrity verification |
| **LLM Integration** | Server-side proxy to Gemini / Claude / OpenAI APIs |

---

## File Structure

```
SOCPlatform/
├── server.js              Express backend (~2400 lines)
│                           - Auth, sessions, RBAC
│                           - Case, playbook, detection rule CRUD
│                           - IOC enrichment proxy (VT + AbuseIPDB)
│                           - IR Copilot (sanitisation + LLM proxy)
│                           - Audit log with HMAC chain
│                           - Email notifications (nodemailer)
│
├── public/
│   └── index.html         Complete SPA frontend (~21000 lines)
│                           - All CSS, HTML, and JavaScript
│                           - 33 embedded playbooks with 359 commands
│                           - 48 embedded SIEM detection rules
│                           - Chart.js analytics
│                           - Copilot chat drawer
│
├── package.json           Dependencies: express, express-rate-limit
├── create-admin.js        Admin account recovery tool
├── backup.bat             Automated backup script
├── soc_platform.db        SQLite database (auto-created)
├── .soc_initial_password  Auto-generated admin password
├── .enc_salt.*            Per-instance encryption salts
├── nginx/                 HTTPS reverse proxy config
│   ├── nginx.conf
│   ├── generate-certs.sh
│   └── generate-certs.bat
├── README.md              Quick-start and overview
├── ANALYST-GUIDE.md       Analyst usage guide
├── DEPLOYMENT-GUIDE.md    Admin deployment guide
└── ARCHITECTURE.md        This file
```

---

## Database Schema

All tables are in `soc_platform.db` (SQLite), auto-created on first start.

```sql
-- Cases (JSON document store with indexed columns for filtering)
cases (
  id TEXT PRIMARY KEY,          -- e.g., "CASE-2026-0042"
  data TEXT NOT NULL,           -- Full case JSON (all fields below)
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  status TEXT,                  -- Indexed: new, triage, investigating, contained, eradicated, recovered, closed
  severity TEXT,                -- Indexed: critical, high, medium, low
  category TEXT,                -- Indexed: malware, phishing, credential, network, data, insider, ddos, cloud, supply_chain, vulnerability, other
  analyst TEXT,                 -- Indexed: assigned analyst display name
  tlp TEXT                      -- RED, AMBER, GREEN, CLEAR
)

-- Case JSON structure (stored in data column):
{
  id, title, description, severity, category, status, analyst, tlp,
  iocs: [{type, value, enrichment?, source?, discoveredAt?}],
  affectedAssets: [{hostname, ip, type, criticality}],
  notes: [{id, text, analyst, timestamp}],
  timeline: [{timestamp, actor, action, detail}],
  tasks: [{title, status, assignee?, dueDate?}],
  evidence: [{description, type, hash?, location?, fileName?, fileData?}],
  relatedCases: [{caseId, relationship}],
  checklistState: {nodeId: {itemIdx: boolean}},
  copilotChat: [{role, content, timestamp}],
  linkedPlaybookId?, currentNode?, playbookHistory?,
  attackTactics?, attackTechniques?,
  executiveSummary?, rootCause?, lessonsLearned?, classification?,
  createdAt, updatedAt, closedAt?
}

-- Playbooks (JSON document store)
playbooks (id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER)

-- Team members (JSON document store, synced with users table)
team (id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER)

-- Users (relational)
users (
  id TEXT PRIMARY KEY,          -- e.g., "admin_1", "u_abc123"
  username TEXT UNIQUE,
  display_name TEXT,
  role TEXT,                    -- admin, analyst, readonly
  password_hash TEXT,           -- scrypt:salt:hash
  totp_secret TEXT,             -- TOTP seed (nullable)
  created_at INTEGER,
  last_login INTEGER,
  active INTEGER DEFAULT 1
)

-- Sessions (relational, in-memory cleanup)
sessions (token TEXT PRIMARY KEY, user_id TEXT, role TEXT, created_at INTEGER, expires_at INTEGER)

-- Settings (key-value, sensitive values AES-256-GCM encrypted)
settings (key TEXT PRIMARY KEY, value TEXT, updated_at INTEGER)

-- Audit log (append-only, HMAC chain)
audit_log (id INTEGER PRIMARY KEY, time INTEGER, actor TEXT, action TEXT, target TEXT, detail TEXT, ip TEXT, hash TEXT)

-- SIEM custom rules
siem_custom_rules (id TEXT PRIMARY KEY, rule_data TEXT, updated_at INTEGER)
```

---

## Security Model

### Authentication
- **Session tokens**: 32-byte hex via `crypto.randomBytes`, stored in `sessions` table with TTL (default 8h)
- **Header-based auth**: `x-session-token` header (no cookies, no CSRF surface)
- **TOTP MFA**: optional per-user, replay protection, +/-1 step drift tolerance
- **Account lockout**: 5 failed attempts = 15-minute lockout, 10 login attempts/min per IP

### Authorisation (RBAC)
Three middleware layers:
- `requireAuth` — any authenticated user
- `requireWrite` — admin + analyst (blocks readonly)
- `requireRole('admin')` — admin only

| Resource | Read | Write | Delete | Admin-Only |
|----------|------|-------|--------|------------|
| Cases | All users | Admin + Analyst | Admin + Analyst | - |
| Playbooks | All users | Admin + Analyst | Admin + Analyst | - |
| Detection Rules | All users | Admin + Analyst | Admin + Analyst | - |
| Users | All (minimal) | - | - | Full CRUD |
| Team | All users | - | - | Edit/Delete |
| Settings | All users | - | - | All changes |
| Audit Log | All users | - | - | Verify integrity |
| IR Copilot | - | Admin + Analyst | Admin + Analyst | Test connection |

### Encryption
- **Secrets at rest**: AES-256-GCM with per-instance random salt (API keys, SMTP password, LLM key)
- **Passwords**: scrypt with per-user 16-byte salt (N=16384, r=8, p=1) + timing-safe comparison
- **Audit chain**: HMAC-SHA256, each entry hashes (previous_hash + time + actor + action + target + detail)

### Input Validation
- Request body size limits: 512KB per case/playbook
- Parameterised SQL (no string concatenation)
- HTML-escaped output (all user content via `esc()` / `escHtml()`)
- IOC format validation (IP, domain, hash, URL, email, CIDR)
- Playbook shape validation (required fields, startNode integrity, ID format)
- Closed-case immutability on all mutation paths

### Production Enforcement (`NODE_ENV=production`)
- `ENCRYPTION_KEY` mandatory
- `SOC_PASSWORD` mandatory
- `AUTH_ENABLED=false` rejected
- CORS wildcard rejected

---

## IR Copilot Architecture

### Flow
```
Analyst → Chat Drawer → POST /api/cases/:id/copilot
                              ↓
                    1. Load case from DB
                    2. Auto-enrich unenriched IOCs (VT + AbuseIPDB, 3s timeout each, max 5)
                    3. Build sanitisation map (internal IPs/hostnames → placeholders)
                    4. Build system prompt (NIST 800-61 expert + full sanitised case context)
                    5. Sanitise chat history (last 20 messages)
                    6. Call LLM provider (Gemini → fallback models, or Claude/OpenAI)
                    7. Desanitise response (placeholders → real values)
                    8. Append to case.copilotChat, save case
                    9. Return response to client
```

### Sanitisation
- Configurable CIDR ranges (default: RFC 1918) and internal domain suffix
- Scans: IOCs, affected assets, description, notes for IP patterns
- Forward map: `192.168.1.50 → [INTERNAL-IP-1]`
- Reverse map: `[INTERNAL-IP-1] → 192.168.1.50` (applied to LLM response)
- External IOCs pass through unsanitised for analysis

### LLM Providers
| Provider | Model | Endpoint | Auth |
|----------|-------|----------|------|
| Gemini | gemini-2.5-flash (with fallback) | `generativelanguage.googleapis.com/v1beta` | Query param `key=` |
| Claude | claude-sonnet-4 | `api.anthropic.com/v1/messages` | Header `x-api-key` |
| OpenAI | gpt-4o | `api.openai.com/v1/chat/completions` | Header `Authorization: Bearer` |

### System Prompt Context
The LLM receives: case title, description, severity, category, status, analyst, TLP, all IOCs with enrichment data (VT verdicts, AbuseIPDB scores), affected assets, MITRE tactics/techniques, current playbook step, last 15 timeline entries, all tasks (done/todo), all evidence, all notes.

---

## API Reference

All endpoints require `x-session-token` header unless marked Public. Auth levels: **Auth** (any user), **Write** (admin + analyst), **Admin** (admin only).

### Authentication
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/auth/login` | Public | Login (supports TOTP) |
| POST | `/api/auth/logout` | Public | Logout |
| GET | `/api/auth/me` | Auth | Current user info |
| POST | `/api/auth/change-password` | Auth | Change own password |
| POST | `/api/auth/unlock/:username` | Admin | Unlock locked account |
| GET | `/api/auth/lockouts` | Admin | List locked accounts |

### MFA
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/auth/totp/status` | Auth | MFA status |
| POST | `/api/auth/totp/setup` | Auth | Generate TOTP secret + QR URI |
| POST | `/api/auth/totp/verify` | Auth | Activate TOTP |
| POST | `/api/auth/totp/disable` | Auth | Disable TOTP (requires password) |
| POST | `/api/auth/totp/reset/:userId` | Admin | Reset user's MFA |

### Cases
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/cases` | Auth | List all cases |
| GET | `/api/cases/:id` | Auth | Single case |
| GET | `/api/cases/stats` | Auth | Case metrics |
| POST | `/api/cases` | Write | Create case |
| PUT | `/api/cases/:id` | Write | Update case |
| DELETE | `/api/cases/:id` | Write | Delete case |
| POST | `/api/cases/:id/notes` | Write | Add note |
| POST | `/api/cases/:id/timeline` | Write | Add timeline entry |
| POST | `/api/cases/:id/copilot` | Write | IR Copilot query (rate limited: 15/min) |
| DELETE | `/api/cases/:id/copilot` | Write | Clear Copilot chat history |

### IR Copilot
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/copilot/test` | Admin | Test LLM connection (returns provider + response time) |

### Playbooks
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/playbooks` | Auth | All playbooks |
| PUT | `/api/playbooks/:id` | Write | Create/update playbook |
| DELETE | `/api/playbooks/:id` | Write | Delete playbook |
| POST | `/api/playbooks/bulk` | Write | Bulk save playbooks |

### Detection Rules
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/siem-rules/custom` | Auth | List custom rules |
| PUT | `/api/siem-rules/custom/:id` | Write | Create/update rule |
| DELETE | `/api/siem-rules/custom/:id` | Write | Delete rule |

### Users & Team
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/users` | Auth | List users (admin: full details; others: minimal) |
| POST | `/api/users` | Admin | Create user |
| PUT | `/api/users/:id` | Admin | Edit user |
| DELETE | `/api/users/:id` | Admin | Delete user |
| GET | `/api/team` | Auth | List team members |
| PUT | `/api/team/:id` | Admin | Update team member |
| DELETE | `/api/team/:id` | Admin | Delete team member |

### Other
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/enrich` | Auth | IOC enrichment proxy (rate limited: 20/min) |
| GET | `/api/audit` | Auth | Query audit log (paginated, filterable) |
| GET | `/api/audit/verify` | Admin | Verify HMAC chain integrity |
| GET | `/api/settings` | Auth | Get settings (secrets return boolean flags only) |
| PUT | `/api/settings/:key` | Admin | Update setting |
| POST | `/api/email/test` | Admin | Send test email |
| GET | `/api/health` | Public | Server status |
| GET | `/api/health/stats` | Admin | Detailed server stats |

---

## Configuration Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `3000` | Listen port |
| `HOST` | `127.0.0.1` | Bind address (`0.0.0.0` for network access) |
| `DB_FILE` | `./soc_platform.db` | Database file path |
| `SOC_PASSWORD` | *(random)* | Initial admin password |
| `ENCRYPTION_KEY` | *(none)* | Master key for AES-256-GCM encryption |
| `SESSION_TTL` | `28800000` | Session duration in ms (8 hours) |
| `NODE_ENV` | *(none)* | `production` enforces security requirements |
| `CORS_ORIGINS` | `self` | Auto-detect or comma-separated origins |
| `SMTP_ALLOW_SELFSIGNED` | `false` | Allow self-signed SMTP certs |

---

## Rate Limits

| Endpoint | Limit | Window |
|----------|-------|--------|
| Login | 10 req | 1 min per IP |
| IOC enrichment | 20 req | 1 min per IP |
| IR Copilot | 15 req | 1 min per IP |
| SIEM ingest | 60 req | 1 min per IP |

---

## Dependencies

Production dependencies (from `package.json`):

| Package | Purpose |
|---------|---------|
| `express` | HTTP server and routing |
| `express-rate-limit` | Request rate limiting |

Optional (install if needed):
| Package | Purpose |
|---------|---------|
| `nodemailer` | Email notifications (SMTP) |
