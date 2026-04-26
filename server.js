/**
 * SOC Playbook Platform — Backend Server
 * Node.js v22+ · built-in node:sqlite · Express
 *
 * No native addons, no build tools required.
 */

'use strict';

const express          = require('express');
const cors             = require('cors');
const { DatabaseSync } = require('node:sqlite');
const path             = require('path');
const crypto           = require('crypto');
let nodemailer; try { nodemailer = require('nodemailer'); } catch(e) { nodemailer = null; }

// ── Production safety checks ─────────────────────────────────────────────────
const NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PROD  = NODE_ENV === 'production';
if(IS_PROD){
  if(!process.env.ENCRYPTION_KEY){
    console.error('\n  FATAL: ENCRYPTION_KEY env var is required in production. Refusing to start.\n');
    process.exit(1);
  }
  if(!process.env.SOC_PASSWORD){
    console.warn('\n  WARN: SOC_PASSWORD env var not set in production.');
    console.warn('  Default admin password is "soc2024" — change after first login or set SOC_PASSWORD env var.\n');
  }
  if(process.env.AUTH_ENABLED === 'false'){
    console.error('\n  FATAL: AUTH_ENABLED=false is not permitted in production. Refusing to start.\n');
    process.exit(1);
  }
  if(process.env.CORS_ORIGINS === '*'){
    console.error('\n  FATAL: CORS_ORIGINS=* is not permitted in production. Refusing to start.\n');
    process.exit(1);
  }
}

// ── Secrets encryption (AES-256-GCM) ─────────────────────────────────────────
// Master key from env var (REQUIRED in production)
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || null;
if(!ENCRYPTION_KEY){
  console.warn('\n  WARN: ENCRYPTION_KEY not set — secrets will be stored in plaintext. Set ENCRYPTION_KEY env var.\n');
}
// Per-instance salt: persisted so encrypted data remains decryptable across restarts
const _encSaltFile = path.join(__dirname, '.enc_salt');
function _getOrCreateSalt(label){
  const fs = require('fs');
  const saltPath = _encSaltFile + '.' + label;
  try{ return fs.readFileSync(saltPath); }catch(e){}
  const salt = crypto.randomBytes(16);
  try{ fs.writeFileSync(saltPath, salt, { mode: 0o600 }); }catch(e){ console.warn('  WARN: Could not persist salt file', saltPath); }
  return salt;
}
const _encKey = ENCRYPTION_KEY
  ? crypto.scryptSync(ENCRYPTION_KEY, _getOrCreateSalt('enc'), 32)
  : null;
// Legacy key for backward compatibility with data encrypted before per-instance salt
const _legacyEncKey = ENCRYPTION_KEY
  ? crypto.scryptSync(ENCRYPTION_KEY, 'soc-platform-v2-salt', 32)
  : null;

function encryptValue(plaintext){
  if(!_encKey || !plaintext) return plaintext;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', _encKey, iv);
  const enc = Buffer.concat([cipher.update(plaintext,'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return 'enc:' + iv.toString('hex') + ':' + tag.toString('hex') + ':' + enc.toString('hex');
}

function _tryDecrypt(key, ivHex, tagHex, dataHex){
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex,'hex'));
  decipher.setAuthTag(Buffer.from(tagHex,'hex'));
  return decipher.update(Buffer.from(dataHex,'hex'),'binary','utf8') + decipher.final('utf8');
}

function decryptValue(stored){
  if(!_encKey || !stored || !stored.startsWith('enc:')) return stored;
  const [, ivHex, tagHex, dataHex] = stored.split(':');
  // Try current key first, then legacy key for backward compatibility
  try{
    return _tryDecrypt(_encKey, ivHex, tagHex, dataHex);
  }catch(e){
    // Fallback: try legacy hardcoded salt key (for data encrypted before per-instance salt migration)
    if(_legacyEncKey){
      try{ return _tryDecrypt(_legacyEncKey, ivHex, tagHex, dataHex); }catch(e2){}
    }
    console.error('[WARN] Decryption failed — key may have changed:', e.message); return stored;
  }
}

const SENSITIVE_KEYS = ['smtp_pass','vt_key','abuseipdb_key','ingest_api_key','llm_api_key'];

// HTML-escape helper for email templates — prevents XSS via user-controlled data
function escHtml(s){ return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }

// ── Password complexity ──────────────────────────────────────────────────────
function validatePassword(pw){
  if(!pw || pw.length < 10) return 'Password must be at least 10 characters';
  if(!/[A-Z]/.test(pw)) return 'Password must contain at least one uppercase letter';
  if(!/[a-z]/.test(pw)) return 'Password must contain at least one lowercase letter';
  if(!/[0-9]/.test(pw)) return 'Password must contain at least one number';
  if(!/[^A-Za-z0-9]/.test(pw)) return 'Password must contain at least one special character (!@#$%^&*)';
  return null; // valid
}

// ── TOTP (RFC 6238) — zero dependencies ──────────────────────────────────────
function generateTOTPSecret(){ return crypto.randomBytes(20).toString('hex'); }

function base32Encode(hex){
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bytes = Buffer.from(hex, 'hex');
  let bits = '', result = '';
  for(const b of bytes) bits += b.toString(2).padStart(8, '0');
  while(bits.length % 5) bits += '0';
  for(let i = 0; i < bits.length; i += 5) result += alphabet[parseInt(bits.substring(i, i+5), 2)];
  return result;
}

function computeTOTP(secretHex, timeStep){
  const time = Math.floor((timeStep || Date.now()/1000) / 30);
  const timeBuffer = Buffer.alloc(8);
  timeBuffer.writeUInt32BE(0, 0);
  timeBuffer.writeUInt32BE(time, 4);
  const hmac = crypto.createHmac('sha1', Buffer.from(secretHex, 'hex')).update(timeBuffer).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24 | hmac[offset+1] << 16 | hmac[offset+2] << 8 | hmac[offset+3]) % 1000000;
  return code.toString().padStart(6, '0');
}

// Track last-used TOTP step per user to prevent replay attacks
const _totpUsedSteps = new Map(); // userId -> last used time step

// Per-user MFA rate limit (5 attempts per 5 min) — prevents brute-forcing 6-digit codes
const _mfaAttempts = new Map(); // userId -> { count, windowStart }
const MFA_MAX_ATTEMPTS = 5;
const MFA_WINDOW_MS = 5 * 60 * 1000;
function checkMfaRateLimit(userId){
  const now = Date.now();
  let entry = _mfaAttempts.get(userId);
  if(!entry || now - entry.windowStart > MFA_WINDOW_MS){
    entry = { count: 0, windowStart: now };
    _mfaAttempts.set(userId, entry);
  }
  if(entry.count >= MFA_MAX_ATTEMPTS){
    const remaining = Math.ceil((MFA_WINDOW_MS - (now - entry.windowStart)) / 60000);
    return `Too many MFA attempts. Try again in ${remaining} minute${remaining!==1?'s':''}.`;
  }
  entry.count++;
  return null;
}
function clearMfaRateLimit(userId){ _mfaAttempts.delete(userId); }
setInterval(() => {
  const cutoff = Date.now() - MFA_WINDOW_MS * 2;
  for(const [uid, e] of _mfaAttempts){
    if(e.windowStart < cutoff) _mfaAttempts.delete(uid);
  }
}, 600_000).unref();
function verifyTOTP(secretHex, token, userId){
  if(!token || token.length !== 6) return false;
  const now = Date.now() / 1000;
  const lastUsedStep = userId ? _totpUsedSteps.get(userId) : null;
  // Allow 1 step drift (±30 seconds)
  for(let i = -1; i <= 1; i++){
    const stepTime = now + i * 30;
    const step = Math.floor(stepTime / 30);
    // Reject replays — already used this code
    if(lastUsedStep !== undefined && lastUsedStep !== null && step <= lastUsedStep) continue;
    if(computeTOTP(secretHex, stepTime) === token){
      if(userId) _totpUsedSteps.set(userId, step);
      return true;
    }
  }
  return false;
}
// Periodic cleanup of replay-tracking map (entries older than 5 min are safe to drop)
setInterval(() => {
  const cutoffStep = Math.floor((Date.now() / 1000 - 300) / 30);
  for(const [uid, step] of _totpUsedSteps){
    if(step < cutoffStep) _totpUsedSteps.delete(uid);
  }
}, 600_000).unref();

// Encrypt/decrypt wrappers for TOTP secrets stored in users.totp_secret
function encryptTotp(secret){ return _encKey ? encryptValue(secret) : secret; }
function decryptTotp(stored){
  if(!stored) return stored;
  return stored.startsWith('enc:') ? decryptValue(stored) : stored;
}

function getTOTPUri(secretHex, username, issuer){
  const secret32 = base32Encode(secretHex);
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(username)}?secret=${secret32}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

// ── Config ────────────────────────────────────────────────────────────────────
const PORT      = parseInt(process.env.PORT    || '3000', 10);
const DB_FILE   = process.env.DB_FILE  || path.join(__dirname, 'soc_platform.db');
const HOST      = process.env.HOST     || '0.0.0.0';  // bind all interfaces by default — set HOST=127.0.0.1 to restrict to loopback
// CORS: comma-separated list of allowed origins, or 'self' to auto-allow the server's own addresses
const CORS_ORIGINS = process.env.CORS_ORIGINS || 'self';
const MAX_BULK  = parseInt(process.env.MAX_BULK || '500', 10); // max records per bulk call

// ── Auth config ───────────────────────────────────────────────────────────────
const AUTH_ENABLED  = process.env.AUTH_ENABLED !== 'false'; // set to 'false' to disable
// Password handling: env var > 'soc2024' default
// Default is intentionally simple for easy first-time setup.
// Operators should change it after first login or set SOC_PASSWORD env var.
const SOC_PASSWORD  = process.env.SOC_PASSWORD  || 'soc2024';
if(!process.env.SOC_PASSWORD){
  console.warn('\n  WARN: SOC_PASSWORD not set — using default password "soc2024".');
  console.warn('  Change the admin password after first login, or set SOC_PASSWORD env var.\n');
}
const SESSION_TTL   = parseInt(process.env.SESSION_TTL || String(8 * 3600 * 1000)); // 8h
// Sessions are persisted to SQLite — survive server restarts

// Legacy SHA-256 hash — kept only for verifying old passwords during migration
function hashPassLegacy(p){ return crypto.createHash('sha256').update(p+'soc-salt-v1').digest('hex'); }

// New: scrypt with random per-user salt (N=2^17=131072, r=8, p=1, 64-byte key — OWASP 2024)
const SCRYPT_N = 131072;
function hashPassNew(p){
  const salt = crypto.randomBytes(16).toString('hex');
  const key  = crypto.scryptSync(p, salt, 64, { N: SCRYPT_N, r: 8, p: 1, maxmem: 256*1024*1024 });
  return 'scrypt:' + SCRYPT_N + ':' + salt + ':' + key.toString('hex');
}

// Verify password against either format (scrypt or legacy SHA-256)
function verifyPass(password, storedHash){
  if(storedHash.startsWith('scrypt:')){
    const parts = storedHash.split(':');
    let n, salt, hash;
    // Format: scrypt:N:salt:hash (new) or scrypt:salt:hash (legacy 16384)
    if(parts.length === 4){
      n = parseInt(parts[1]); salt = parts[2]; hash = parts[3];
    } else {
      n = 16384; salt = parts[1]; hash = parts[2];
    }
    const key = crypto.scryptSync(password, salt, 64, { N: n, r: 8, p: 1, maxmem: 256*1024*1024 });
    return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), key);
  }
  // Legacy SHA-256 fallback — timing-safe comparison
  const a = Buffer.from(storedHash, 'utf8');
  const b = Buffer.from(hashPassLegacy(password), 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Is this hash in the old format? (needs upgrade after successful login)
function isLegacyHash(storedHash){
  if(!storedHash.startsWith('scrypt:')) return true;
  // scrypt:N:salt:hash (new) vs scrypt:salt:hash (legacy)
  const parts = storedHash.split(':');
  if(parts.length !== 4) return true;
  // Old N value also counts as legacy — upgrade
  return parseInt(parts[1]) < SCRYPT_N;
}
// ── Login lockout (in-memory, no DB change needed) ────────────────────────────
// Map: username.toLowerCase() → { count, lockedUntil }
const _loginAttempts = new Map();
const LOCKOUT_MAX      = 5;          // failures before lockout
const LOCKOUT_DURATION = 15 * 60_000; // 15 minutes in ms
const LOCKOUT_WINDOW   = 10 * 60_000; // reset counter after 10 min of no attempts

function checkLockout(username){
  const key = username.toLowerCase();
  const entry = _loginAttempts.get(key);
  if(!entry) return null; // not locked
  if(entry.lockedUntil && Date.now() < entry.lockedUntil){
    const remaining = Math.ceil((entry.lockedUntil - Date.now()) / 60_000);
    return `Account locked — too many failed attempts. Try again in ${remaining} minute${remaining!==1?'s':''}.`;
  }
  // Lockout expired — clear it
  if(entry.lockedUntil && Date.now() >= entry.lockedUntil){
    _loginAttempts.delete(key);
  }
  return null;
}

function recordFailedLogin(username){
  const key = username.toLowerCase();
  const now = Date.now();
  let entry = _loginAttempts.get(key) || { count: 0, firstFail: now, lockedUntil: null };
  // Reset window if been a while since last attempt
  if(now - entry.firstFail > LOCKOUT_WINDOW && !entry.lockedUntil){
    entry = { count: 0, firstFail: now, lockedUntil: null };
  }
  entry.count++;
  if(entry.count >= LOCKOUT_MAX){
    entry.lockedUntil = now + LOCKOUT_DURATION;
  }
  _loginAttempts.set(key, entry);
  return entry.count;
}

function clearFailedLogins(username){
  _loginAttempts.delete(username.toLowerCase());
}

// Clean stale lockout entries every 30 min
setInterval(() => {
  const now = Date.now();
  for(const [key, entry] of _loginAttempts){
    if(!entry.lockedUntil && now - entry.firstFail > LOCKOUT_WINDOW) _loginAttempts.delete(key);
    if(entry.lockedUntil && now > entry.lockedUntil + 60_000) _loginAttempts.delete(key);
  }
}, 30 * 60_000).unref();

// ── Session helpers (SQLite-backed, survive restarts, sliding TTL) ────────────
// Prepared statements are initialised lazily after db is ready (below).
let _stmtInsertSession, _stmtGetSession, _stmtTouchSession,
    _stmtDeleteSession, _stmtDeleteUserSessions, _stmtPurgeSessions;

function newSession(userId, role){
  const id = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  _stmtInsertSession.run(id, userId, role, now, now);
  return id;
}

function validSession(id){
  if(!id) return null;
  const s = _stmtGetSession.get(id);
  if(!s) return null;
  const now = Date.now();
  // Sliding window: expire on inactivity, not on age from creation
  if(now - s.last_seen > SESSION_TTL){
    _stmtDeleteSession.run(id);
    return null;
  }
  // Touch last_seen so active sessions never time out mid-investigation
  _stmtTouchSession.run(now, id);
  return { userId: s.user_id, role: s.role, createdAt: s.created_at };
}

function deleteSession(token){
  if(token) _stmtDeleteSession.run(token);
}

function deleteSessionsForUser(userId){
  _stmtDeleteUserSessions.run(userId);
}

// Clean expired sessions every hour
setInterval(() => {
  const cutoff = Date.now() - SESSION_TTL;
  try { _stmtPurgeSessions.run(cutoff); } catch(e) { /* db may not be ready yet */ }
}, 3600_000).unref();

// ── Express ───────────────────────────────────────────────────────────────────
const app = express();

// Trust proxy headers when behind a reverse proxy (nginx, CloudFlare, etc.)
// Set TRUST_PROXY env var to: 'true', a number of hops, or a list of trusted IPs
if(process.env.TRUST_PROXY){
  const tp = process.env.TRUST_PROXY;
  app.set('trust proxy', tp === 'true' ? true : (isNaN(parseInt(tp)) ? tp.split(',').map(s=>s.trim()) : parseInt(tp)));
}

// CORS: 'self' = allow requests from same server (any IP), '*' = allow all, or specify explicit origins
const corsOptions = CORS_ORIGINS === '*'
  ? {}
  : CORS_ORIGINS === 'self'
    ? { origin: (origin, cb) => {
        // Allow requests with no Origin header (same-origin, curl, etc.) — restrict in production
        if(!origin){
          if(IS_PROD) return cb(new Error('CORS: Origin header required in production'), false);
          return cb(null, true);
        }
        // Allow localhost and any of the server's own IPs
        try {
          const url = new URL(origin);
          const os = require('os');
          const localAddrs = ['localhost','127.0.0.1','::1'];
          Object.values(os.networkInterfaces()).flat().forEach(i => { if(i.address) localAddrs.push(i.address); });
          const defaultPort = url.protocol === 'https:' ? '443' : '80';
          if(localAddrs.includes(url.hostname) && parseInt(url.port || defaultPort) === PORT) return cb(null, true);
        } catch(e) {}
        cb(new Error('CORS: origin not allowed'), false);
      }}
    : { origin: CORS_ORIGINS.split(',').map(s => s.trim()) };
app.use(cors(corsOptions));

// ── Security headers ─────────────────────────────────────────────────────────
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options',  'nosniff');
  res.setHeader('X-Frame-Options',         'SAMEORIGIN');
  res.setHeader('X-XSS-Protection',        '1; mode=block');
  res.setHeader('Referrer-Policy',         'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy',      'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  // HSTS — only set when request is HTTPS (prevents lockout in HTTP-only dev)
  if(req.secure || req.headers['x-forwarded-proto'] === 'https'){
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  // No-cache on API responses to prevent sensitive data caching
  if(req.path.startsWith('/api/')){
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
  }
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; " +
    "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; " +
    "font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self';"
  );
  next();
});

// ── Rate limiting (no external deps) ─────────────────────────────────────────
const _rateMap = new Map();
const RATE_WINDOW = 60_000;  // 1 minute
const RATE_MAX    = 300;     // requests per IP per minute
app.use('/api', (req, res, next) => {
  const ip  = req.ip || 'unknown';
  const now = Date.now();
  let entry = _rateMap.get(ip) || { count: 0, start: now };
  if (now - entry.start > RATE_WINDOW) { entry = { count: 0, start: now }; }
  entry.count++;
  _rateMap.set(ip, entry);
  if (entry.count > RATE_MAX) {
    return res.status(429).json({ error: 'Too many requests — slow down' });
  }
  next();
});

// Stricter rate limit factory for sensitive endpoints
function makeStrictLimit(maxPerMin, name){
  const map = new Map();
  setInterval(() => {
    const cutoff = Date.now() - 120_000;
    for(const [k, e] of map) if(e.start < cutoff) map.delete(k);
  }, 120_000).unref();
  return (req, res, next) => {
    const key = req.ip || 'unknown';
    const now = Date.now();
    let e = map.get(key) || { count: 0, start: now };
    if(now - e.start > 60_000) e = { count: 0, start: now };
    e.count++;
    map.set(key, e);
    if(e.count > maxPerMin){
      return res.status(429).json({ error: `Rate limit exceeded for ${name}` });
    }
    next();
  };
}
const enrichRateLimit = makeStrictLimit(20, 'IOC enrichment');
const ingestRateLimit = makeStrictLimit(60, 'incident ingest');
// Clean up stale rate-limit entries every 5 min
setInterval(() => {
  const cutoff = Date.now() - RATE_WINDOW * 2;
  for (const [ip, e] of _rateMap) { if (e.start < cutoff) _rateMap.delete(ip); }
}, 300_000).unref();

// Default JSON body limit — 5MB (was 25MB which is excessive for typical SOC operations)
// Bulk endpoints and case saves with attachments use a separate higher limit
const STANDARD_BODY_LIMIT = '5mb';
const BULK_BODY_LIMIT = '25mb';
const standardJson = express.json({ limit: STANDARD_BODY_LIMIT });
const bulkJson     = express.json({ limit: BULK_BODY_LIMIT });
app.use((req, res, next) => {
  // Use larger limit only for endpoints that legitimately handle attachments / bulk
  if(req.path === '/api/playbooks/bulk' || req.path === '/api/incidents/bulk' ||
     /^\/api\/cases\/[^/]+$/.test(req.path) || /^\/api\/incidents\/[^/]+$/.test(req.path)){
    return bulkJson(req, res, next);
  }
  standardJson(req, res, next);
});

// ── 413 error handler — MUST be after express.json to catch body-too-large ───
app.use((err, req, res, next) => {
  if (err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request too large — reduce attachment sizes' });
  }
  next(err);
});
app.use(express.static(path.join(__dirname, 'public'), { etag: false, maxAge: 0 }));

// ── Auth middleware ───────────────────────────────────────────────────────────
function requireAuth(req, res, next){
  if(!AUTH_ENABLED){ req.session = { userId:'anon', role:'admin' }; return next(); }
  const token = req.headers['x-session-token'];
  const sess = validSession(token);
  if(!sess) return res.status(401).json({ error: 'Unauthorized' });
  // Read current role from DB — session role may be stale
  const user = getUserById(sess.userId);
  req.session = { ...sess, role: user?.role || sess.role };
  next();
}

// Per-IP login rate limiting (stricter than global)
const _loginRateMap = new Map();
const LOGIN_RATE_MAX = 10; // max login attempts per IP per minute
setInterval(() => { _loginRateMap.clear(); }, 60_000).unref();

// Login endpoint — public (no auth required)
app.post('/api/auth/login', (req, res) => {
  const loginIp = req.ip || 'unknown';
  const loginCount = (_loginRateMap.get(loginIp) || 0) + 1;
  _loginRateMap.set(loginIp, loginCount);
  if(loginCount > LOGIN_RATE_MAX)
    return res.status(429).json({ error: 'Too many login attempts from this IP. Try again later.' });
  const { username, password } = req.body || {};
  if(!username || !password) return res.status(400).json({ error: 'Username and password required' });

  // Check lockout before hitting DB
  const lockMsg = checkLockout(username);
  if(lockMsg){
    writeAudit(username, 'auth.login_fail', null, 'Blocked — account locked', getClientIp(req));
    return res.status(429).json({ error: lockMsg });
  }

  const user = getUserByUsername(username);
  if(!user || !verifyPass(password, user.password_hash)){
    const attempts = recordFailedLogin(username);
    const remaining = Math.max(0, LOCKOUT_MAX - attempts);
    const detail = attempts >= LOCKOUT_MAX
      ? `Account locked after ${LOCKOUT_MAX} failed attempts`
      : `Invalid credentials (${attempts}/${LOCKOUT_MAX} attempts)`;
    writeAudit(username||'unknown', 'auth.login_fail', null, detail, getClientIp(req));
    const errMsg = attempts >= LOCKOUT_MAX
      ? `Account locked after ${LOCKOUT_MAX} failed attempts. Try again in ${Math.ceil(LOCKOUT_DURATION/60_000)} minutes.`
      : `Invalid username or password${remaining>0?' ('+remaining+' attempt'+(remaining!==1?'s':'')+' remaining)':''}`;
    return res.status(attempts >= LOCKOUT_MAX ? 429 : 401).json({ error: errMsg });
  }

  // Success — clear any failed attempts
  clearFailedLogins(username);

  // Check if TOTP/MFA is enabled for this user
  const { totp } = req.body;
  const fullUser = db.prepare('SELECT totp_secret FROM users WHERE id=?').get(user.id);
  if(fullUser?.totp_secret){
    // TOTP is enabled — require code
    if(!totp) return res.status(200).json({ mfaRequired: true, message: 'Enter your 6-digit authenticator code' });
    // Per-user MFA rate limit
    const mfaLockMsg = checkMfaRateLimit(user.id);
    if(mfaLockMsg){
      writeAudit(user.username, 'auth.mfa_fail', null, 'MFA rate-limited', getClientIp(req));
      return res.status(429).json({ error: mfaLockMsg, mfaRequired: true });
    }
    const secret = decryptTotp(fullUser.totp_secret);
    if(!verifyTOTP(secret, String(totp), user.id)){
      writeAudit(user.username, 'auth.mfa_fail', null, 'Invalid TOTP code', getClientIp(req));
      return res.status(401).json({ error: 'Invalid authenticator code', mfaRequired: true });
    }
    clearMfaRateLimit(user.id);
  }

  // Silent hash upgrade: migrate legacy SHA-256 → scrypt on successful login
  if(isLegacyHash(user.password_hash)){
    try{ db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hashPassNew(password), user.id); }catch(e){ console.error('[WARN] Hash upgrade failed for', user.id, e.message); }
  }
  try{ db.prepare('UPDATE users SET last_login=? WHERE id=?').run(Date.now(), user.id); }catch(e){ console.error('[WARN] Last login update failed for', user.id, e.message); }
  const token = newSession(user.id, user.role);
  writeAudit(user.username, 'auth.login', null, `Login successful${fullUser?.totp_secret?' (MFA verified)':''}`, getClientIp(req));
  res.json({ token, ttl: SESSION_TTL, user: { id:user.id, username:user.username, displayName:user.display_name, role:user.role } });
});

// Logout endpoint
app.post('/api/auth/logout', (req, res) => {
  const token = req.headers['x-session-token'];
  const sess = token ? _stmtGetSession.get(token) : null;
  const user = sess ? getUserById(sess.user_id) : null;
  deleteSession(token);
  if(user) writeAudit(user.username, 'auth.logout', null, null, getClientIp(req));
  res.json({ ok: true });
});

// Auth check — returns current user if authenticated
app.get('/api/auth/check', (req, res) => {
  const token = req.headers['x-session-token'];
  const sess = validSession(token);
  if(!sess) return res.json({ authenticated: false, enabled: AUTH_ENABLED });
  const user = getUserById(sess.userId);
  res.json({ authenticated: true, enabled: AUTH_ENABLED,
    user: user ? { id:user.id, username:user.username, displayName:user.display_name, role:user.role } : null });
});

// Current user shortcut
app.get('/api/auth/me', requireAuth, (req, res) => {
  const user = getUserById(req.session.userId);
  if(!user) return res.status(404).json({ error: 'User not found' });
  res.json({ id:user.id, username:user.username, displayName:user.display_name, role:user.role, lastLogin:user.last_login });
});

// ── Database ──────────────────────────────────────────────────────────────────
let db;
try {
  db = new DatabaseSync(DB_FILE);
} catch(e) {
  console.error('\n  ERROR: Cannot open database file:', DB_FILE);
  console.error('  Reason:', e.message);
  console.error('  Check: file exists, folder is writable, not locked by another process.\n');
  process.exit(1);
}

try {
  db.exec(`PRAGMA journal_mode = WAL;`);
  db.exec(`PRAGMA foreign_keys = ON;`);
  db.exec(`PRAGMA synchronous = NORMAL;`);
} catch(e) {
  console.error('\n  ERROR: Database PRAGMA setup failed:', e.message, '\n');
  process.exit(1);
}

try {
  db.exec(`
  CREATE TABLE IF NOT EXISTS incidents (
    id          TEXT PRIMARY KEY,
    data        TEXT NOT NULL,
    created_at  INTEGER NOT NULL DEFAULT (unixepoch() * 1000),
    updated_at  INTEGER NOT NULL DEFAULT (unixepoch() * 1000),
    status      TEXT NOT NULL DEFAULT 'open',
    severity    TEXT NOT NULL DEFAULT 'high',
    analyst     TEXT NOT NULL DEFAULT '',
    playbook_id TEXT NOT NULL DEFAULT ''
  );
  CREATE TABLE IF NOT EXISTS playbooks (
    id         TEXT PRIMARY KEY,
    data       TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch() * 1000)
  );
  CREATE TABLE IF NOT EXISTS team (
    id         TEXT PRIMARY KEY,
    data       TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch() * 1000)
  );
  CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch() * 1000)
  );
  CREATE TABLE IF NOT EXISTS users (
    id           TEXT PRIMARY KEY,
    username     TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'analyst',
    password_hash TEXT NOT NULL,
    created_at   INTEGER NOT NULL DEFAULT (unixepoch() * 1000),
    last_login   INTEGER,
    active       INTEGER NOT NULL DEFAULT 1,
    totp_secret  TEXT
  );
  CREATE TABLE IF NOT EXISTS audit_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    time    INTEGER NOT NULL DEFAULT (unixepoch() * 1000),
    actor   TEXT NOT NULL DEFAULT 'system',
    action  TEXT NOT NULL,
    target  TEXT,
    detail  TEXT,
    ip      TEXT,
    hash    TEXT
  );
  CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    role       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
`);

// ── Schema migrations (safe if columns already exist) ────────────────────────
try { db.exec('ALTER TABLE audit_log ADD COLUMN hash TEXT'); } catch(e) { /* already exists */ }
try { db.exec('ALTER TABLE users ADD COLUMN totp_secret TEXT'); } catch(e) { /* already exists */ }

// ── Performance indexes (idempotent — safe to run on existing DB) ─────────────
try {
  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_audit_time   ON audit_log(time DESC);
    CREATE INDEX IF NOT EXISTS idx_audit_actor  ON audit_log(actor);
    CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);
    CREATE INDEX IF NOT EXISTS idx_inc_status   ON incidents(status);
    CREATE INDEX IF NOT EXISTS idx_inc_severity ON incidents(severity);
    CREATE INDEX IF NOT EXISTS idx_inc_analyst  ON incidents(analyst);
    CREATE INDEX IF NOT EXISTS idx_inc_updated  ON incidents(updated_at DESC);
  `);
} catch(e) { console.warn('  [WARN] Index creation skipped:', e.message); }

// ── SIEM tables (created once at startup) ────────────────────────────────────
try {
  db.exec(`
    CREATE TABLE IF NOT EXISTS siem_cases (
      id TEXT PRIMARY KEY,
      linked_rule_id TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL,
      analyst TEXT NOT NULL,
      opened_at INTEGER NOT NULL,
      closed_at INTEGER,
      case_data TEXT NOT NULL,
      created_at INTEGER NOT NULL DEFAULT (unixepoch() * 1000),
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS siem_custom_rules (
      id TEXT PRIMARY KEY,
      rule_data TEXT NOT NULL,
      author TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
  `);
} catch(e) { console.warn('  [WARN] SIEM tables creation skipped:', e.message); }

// ── Cases table (unified case management) ────────────────────────────────────
try {
  db.exec(`
    CREATE TABLE IF NOT EXISTS cases (
      id          TEXT PRIMARY KEY,
      data        TEXT NOT NULL,
      created_at  INTEGER NOT NULL DEFAULT (unixepoch() * 1000),
      updated_at  INTEGER NOT NULL,
      status      TEXT NOT NULL DEFAULT 'new',
      severity    TEXT NOT NULL DEFAULT 'high',
      category    TEXT NOT NULL DEFAULT 'other',
      analyst     TEXT NOT NULL DEFAULT '',
      tlp         TEXT NOT NULL DEFAULT 'AMBER'
    );
    CREATE INDEX IF NOT EXISTS idx_case_status   ON cases(status);
    CREATE INDEX IF NOT EXISTS idx_case_severity ON cases(severity);
    CREATE INDEX IF NOT EXISTS idx_case_category ON cases(category);
    CREATE INDEX IF NOT EXISTS idx_case_analyst  ON cases(analyst);
    CREATE INDEX IF NOT EXISTS idx_case_updated  ON cases(updated_at DESC);
    CREATE INDEX IF NOT EXISTS idx_case_tlp      ON cases(tlp);
  `);
} catch(e) { console.warn('  [WARN] Cases table creation skipped:', e.message); }
} catch(e) {
  console.error('\n  ERROR: Database table creation failed:', e.message);
  console.error('  The database file may be corrupted. Try deleting soc_platform.db and restarting.\n');
  process.exit(1);
}

// ── Prepared statements (created once at startup) ─────────────────────────────
// ── Session prepared statements (need db to exist first) ──────────────────────
_stmtInsertSession    = db.prepare('INSERT INTO sessions(id,user_id,role,created_at,last_seen) VALUES(?,?,?,?,?)');
_stmtGetSession       = db.prepare('SELECT user_id,role,created_at,last_seen FROM sessions WHERE id=?');
_stmtTouchSession     = db.prepare('UPDATE sessions SET last_seen=? WHERE id=?');
_stmtDeleteSession    = db.prepare('DELETE FROM sessions WHERE id=?');
_stmtDeleteUserSessions = db.prepare('DELETE FROM sessions WHERE user_id=?');
_stmtPurgeSessions    = db.prepare('DELETE FROM sessions WHERE last_seen<?');

// ── Settings helpers ──────────────────────────────────────────────────────────
// Use cached statements so the settings table is only prepared once
let _stmtGetSetting, _stmtSetSetting;
function getSetting(key, def=''){
  try{
    if(!_stmtGetSetting) _stmtGetSetting = db.prepare('SELECT value FROM settings WHERE key=?');
    const r = _stmtGetSetting.get(key);
    if(!r) return def;
    // Auto-decrypt sensitive keys
    return SENSITIVE_KEYS.includes(key) ? decryptValue(r.value) : r.value;
  } catch(e){ return def; }
}
function setSetting(key, value){
  if(!_stmtSetSetting) _stmtSetSetting = db.prepare('INSERT OR REPLACE INTO settings(key,value,updated_at) VALUES(?,?,?)');
  // Auto-encrypt sensitive keys
  const stored = SENSITIVE_KEYS.includes(key) ? encryptValue(String(value)) : String(value);
  _stmtSetSetting.run(key, stored, Date.now());
}

// ── User helpers ─────────────────────────────────────────────────────────────
let _stmtGetUser, _stmtGetUserByUsername, _stmtCreateUser, _stmtUpdateUser,
    _stmtListUsers, _stmtSetLastLogin, _stmtDeactivateUser;

function ensureDefaultAdmin(){
  // Create a default admin user on first run if no users exist
  try{
    if(!_stmtListUsers) _stmtListUsers = db.prepare('SELECT id,username,display_name,role,active,created_at,last_login FROM users WHERE active=1 ORDER BY created_at');
    const users = _stmtListUsers.all();
    if(users.length === 0){
      if(!_stmtCreateUser) _stmtCreateUser = db.prepare(
        'INSERT OR IGNORE INTO users(id,username,display_name,role,password_hash,created_at) VALUES(?,?,?,?,?,?)'
      );
      _stmtCreateUser.run('admin_1', 'admin', 'Administrator', 'admin', hashPassNew(SOC_PASSWORD), Date.now());
      // Also create a matching team member so the admin appears in team views
      const member = { id:'admin_1', name:'Administrator', role:'SOC Admin', initials:'AD', colorId:'red', isMe:false };
      q.upsertMbr.run('admin_1', JSON.stringify(member), Date.now());
      console.log('  Created default admin: username=admin  password=' + (process.env.SOC_PASSWORD ? '(from SOC_PASSWORD env)' : 'soc2024'));
    }
    // Ensure admin user always has a team member entry (handles upgrades from older versions)
    const adminUser = db.prepare('SELECT id, display_name FROM users WHERE id=?').get('admin_1');
    if(adminUser){
      const existing = db.prepare('SELECT id FROM team WHERE id=?').get('admin_1');
      if(!existing){
        const inits = adminUser.display_name.split(' ').map(w=>w[0]).join('').toUpperCase().slice(0,2) || 'AD';
        const member = { id:'admin_1', name:adminUser.display_name, role:'SOC Admin', initials:inits, colorId:'red', isMe:false };
        q.upsertMbr.run('admin_1', JSON.stringify(member), Date.now());
      }
    }
  }catch(e){ console.error('[ERROR] ensureDefaultAdmin:', e.message); }
}

function getUserById(id){
  try{
    if(!_stmtGetUser) _stmtGetUser = db.prepare('SELECT id,username,display_name,role,active,created_at,last_login FROM users WHERE id=?');
    return _stmtGetUser.get(id) || null;
  }catch(e){ return null; }
}

function getUserByUsername(username){
  try{
    if(!_stmtGetUserByUsername) _stmtGetUserByUsername = db.prepare('SELECT * FROM users WHERE username=? AND active=1');
    return _stmtGetUserByUsername.get(username) || null;
  }catch(e){ return null; }
}

function listUsers(){
  try{
    if(!_stmtListUsers) _stmtListUsers = db.prepare('SELECT id,username,display_name,role,active,created_at,last_login FROM users WHERE active=1 ORDER BY created_at');
    return _stmtListUsers.all();
  }catch(e){ return []; }
}

function requireRole(...roles){
  return (req, res, next) => {
    if(!AUTH_ENABLED){ req.session = { userId:'anon', role:'admin' }; return next(); }
    const sess = validSession(req.headers['x-session-token']);
    if(!sess) return res.status(401).json({ error: 'Unauthorized' });
    // Always read the current role from the DB — session role may be stale after promotion/demotion
    const user = getUserById(sess.userId);
    const currentRole = user?.role || sess.role;
    if(roles.length && !roles.includes(currentRole))
      return res.status(403).json({ error: 'Forbidden — insufficient role' });
    req.session = { ...sess, role: currentRole };
    next();
  };
}

// Block read-only users from all mutation operations
function requireWrite(req, res, next){
  if(!AUTH_ENABLED){ req.session = { userId:'anon', role:'admin' }; return next(); }
  const sess = validSession(req.headers['x-session-token']);
  if(!sess) return res.status(401).json({ error: 'Unauthorized' });
  // Always read the current role from the DB
  const user = getUserById(sess.userId);
  const currentRole = user?.role || sess.role;
  if(currentRole === 'readonly')
    return res.status(403).json({ error: 'Read-only accounts cannot make changes' });
  req.session = { ...sess, role: currentRole };
  next();
}

// ── Email helper ──────────────────────────────────────────────────────────────
async function sendEmail(to, subject, html){
  if(!nodemailer) return { ok:false, error:'nodemailer not installed — run: npm install nodemailer' };
  const smtpHost = getSetting('smtp_host','');
  const smtpPort = parseInt(getSetting('smtp_port','587'));
  const smtpUser = getSetting('smtp_user','');
  const smtpPass = getSetting('smtp_pass','');
  const smtpFrom = getSetting('smtp_from', smtpUser || 'soc@localhost');
  if(!smtpHost) return { ok:false, error:'SMTP not configured — go to Settings' };
  try{
    const transporter = nodemailer.createTransport({
      host: smtpHost, port: smtpPort,
      secure: smtpPort === 465,
      auth: smtpUser ? { user: smtpUser, pass: smtpPass } : undefined,
      tls: { rejectUnauthorized: process.env.SMTP_ALLOW_SELFSIGNED === 'true' ? false : true }
    });
    await transporter.sendMail({ from: smtpFrom, to, subject, html });
    return { ok: true };
  }catch(e){ return { ok:false, error: e.message }; }
}

function incidentEmailHtml(inc, subject, bodyText){
  const sev = inc.severity||'';
  const sevColor = sev==='critical'?'#E24B4A':sev==='high'?'#E87722':sev==='medium'?'#BA7517':'#3B6D11';
  const org = getSetting('org_name','SOC Platform');
  return `<!DOCTYPE html><html><body style="font-family:Arial,sans-serif;background:#f5f5f5;margin:0;padding:20px">
  <div style="max-width:560px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,.08)">
    <div style="background:#1A1D27;padding:20px 24px;display:flex;align-items:center;gap:12px">
      <span style="font-size:20px">🛡</span>
      <span style="color:#fff;font-weight:700;font-size:16px">${escHtml(org)}</span>
    </div>
    <div style="padding:24px">
      <h2 style="margin:0 0 16px;color:#1A1A18;font-size:18px">${escHtml(subject)}</h2>
      <div style="background:#f8f7f4;border-radius:6px;padding:14px;margin-bottom:16px">
        <div style="margin-bottom:6px"><strong>Incident:</strong> ${escHtml(inc.id)} — ${escHtml(inc.name)}</div>
        <div style="margin-bottom:6px"><strong>Severity:</strong> <span style="color:${sevColor};font-weight:600;text-transform:uppercase">${escHtml(sev)}</span></div>
        <div style="margin-bottom:6px"><strong>Assigned to:</strong> ${escHtml(inc.analyst||'Unassigned')}</div>
        <div><strong>Status:</strong> ${escHtml(inc.status)}</div>
      </div>
      <p style="color:#5A5955;margin:0 0 16px">${escHtml(bodyText)}</p>
      <p style="color:#8A8880;font-size:12px;margin:0;border-top:1px solid #E0DDD4;padding-top:12px">
        This notification was sent by ${escHtml(org)} SOC Platform. Log in to view and respond to this incident.
      </p>
    </div>
  </div>
</body></html>`;
}

async function notifyUser(userId, inc, subject, bodyText){
  const user = getUserById(userId);
  const email = user ? getSetting('user_email_'+userId, '') : '';
  if(!email) return;
  await sendEmail(email, subject, incidentEmailHtml(inc, subject, bodyText));
}

const q = {
  allInc:    db.prepare('SELECT data FROM incidents ORDER BY created_at DESC'),
  getInc:    db.prepare('SELECT data FROM incidents WHERE id = ?'),
  upsertInc: db.prepare(`
    INSERT INTO incidents (id,data,created_at,updated_at,status,severity,analyst,playbook_id)
    VALUES (?,?,?,?,?,?,?,?)
    ON CONFLICT(id) DO UPDATE SET
      data=excluded.data, updated_at=excluded.updated_at,
      status=excluded.status, severity=excluded.severity, analyst=excluded.analyst
  `),
  delInc:    db.prepare('DELETE FROM incidents WHERE id = ?'),
  countInc:  db.prepare('SELECT COUNT(*) as c FROM incidents'),

  allPb:     db.prepare('SELECT data FROM playbooks ORDER BY id'),
  upsertPb:  db.prepare(`
    INSERT INTO playbooks (id,data,updated_at) VALUES (?,?,?)
    ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at
  `),
  delPb:     db.prepare('DELETE FROM playbooks WHERE id = ?'),
  countPb:   db.prepare('SELECT COUNT(*) as c FROM playbooks'),

  allTeam:   db.prepare('SELECT data FROM team ORDER BY id'),
  upsertMbr: db.prepare(`
    INSERT INTO team (id,data,updated_at) VALUES (?,?,?)
    ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at
  `),
  delMbr:    db.prepare('DELETE FROM team WHERE id = ?'),
  countTeam: db.prepare('SELECT COUNT(*) as c FROM team'),

  // Cases (unified case management)
  allCases:   db.prepare('SELECT data FROM cases ORDER BY updated_at DESC'),
  getCase:    db.prepare('SELECT data FROM cases WHERE id = ?'),
  upsertCase: db.prepare(`
    INSERT INTO cases (id,data,created_at,updated_at,status,severity,category,analyst,tlp)
    VALUES (?,?,?,?,?,?,?,?,?)
    ON CONFLICT(id) DO UPDATE SET
      data=excluded.data, updated_at=excluded.updated_at,
      status=excluded.status, severity=excluded.severity,
      category=excluded.category, analyst=excluded.analyst, tlp=excluded.tlp
  `),
  delCase:    db.prepare('DELETE FROM cases WHERE id = ?'),
  countCases: db.prepare('SELECT COUNT(*) as c FROM cases'),
};

// ── System Audit Log ─────────────────────────────────────────────────────────
let _stmtWriteAudit;
// ── Audit log with hash chain for tamper detection ────────────────────────────
let _lastAuditHash = null;
function _getLastAuditHash(){
  if(_lastAuditHash) return _lastAuditHash;
  try{
    const last = db.prepare('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1').get();
    _lastAuditHash = last?.hash || '0';
  }catch(e){ _lastAuditHash = '0'; }
  return _lastAuditHash;
}

// Dedicated HMAC key for audit chain — derived from ENCRYPTION_KEY (or fallback warned at startup)
const _auditHmacKey = ENCRYPTION_KEY
  ? crypto.scryptSync(ENCRYPTION_KEY, _getOrCreateSalt('audit'), 32)
  : _getOrCreateSalt('audit-fallback');  // random per-instance key persisted to disk
if(!ENCRYPTION_KEY) console.warn('  WARN: Audit log HMAC using auto-generated fallback key — set ENCRYPTION_KEY for full tamper-evident audit.');

function writeAudit(actor, action, target, detail, ip){
  try{
    if(!_stmtWriteAudit) _stmtWriteAudit = db.prepare(
      'INSERT INTO audit_log(time,actor,action,target,detail,ip,hash) VALUES(?,?,?,?,?,?,?)'
    );
    const time = Date.now();
    const prevHash = _getLastAuditHash();
    // Hash chain: HMAC(prevHash | time | actor | action | target | detail | ip) — 128-bit truncation
    const payload = [prevHash, time, actor||'system', action, target||'', detail||'', ip||''].join('|');
    const hash = crypto.createHmac('sha256', _auditHmacKey)
      .update(payload).digest('hex').substring(0, 32);
    _stmtWriteAudit.run(time, actor||'system', action, target||null, detail||null, ip||null, hash);
    _lastAuditHash = hash;
  }catch(e){ console.error('[WARN] Audit log write failed:', e.message); }
}

// Trust X-Forwarded-For only if 'trust proxy' is configured (Express respects this)
function getClientIp(req){
  return req.ip || req.socket?.remoteAddress || null;
}

// GET /api/audit — all authenticated users see all events
app.get('/api/audit', requireAuth, wrap((req, res) => {
  const isAdmin = req.session.role === 'admin';
  const selfUser = getUserById(req.session.userId);
  const selfUsername = selfUser?.username || '';

  const limit  = Math.min(parseInt(req.query.limit)||100, 10000);
  const offset = Math.max(parseInt(req.query.offset)||0, 0);
  const actor  = req.query.actor||'';
  const action = req.query.action||'';
  const search = req.query.search||'';
  const from   = parseInt(req.query.from)||0;
  const to     = parseInt(req.query.to)||0;

  // Date range validation — reject impossible ranges
  if(from && to && from > to)
    return res.status(400).json({ error: 'from date must be before to date' });

  let where = 'WHERE 1=1';
  const params = [];

  if(actor){
    where += ' AND actor=?';
    params.push(actor);
  }

  if(action) { where += ' AND action LIKE ?'; params.push(action+'%'); }
  if(search) { where += ' AND (target LIKE ? OR detail LIKE ?)'; params.push('%'+search+'%','%'+search+'%'); }
  if(from)   { where += ' AND time>=?'; params.push(from); }
  if(to)     { where += ' AND time<=?'; params.push(to); }

  const rows  = db.prepare(`SELECT * FROM audit_log ${where} ORDER BY time DESC LIMIT ? OFFSET ?`)
    .all(...params, limit, offset);
  const total = db.prepare(`SELECT COUNT(*) as c FROM audit_log ${where}`)
    .get(...params).c;
  const actors = db.prepare('SELECT DISTINCT actor FROM audit_log ORDER BY actor').all().map(r=>r.actor);

  res.json({ rows, total, limit, offset, actors });
}));

// ── Audit chain verification (admin only) ────────────────────────────────────
app.get('/api/audit/verify', requireRole('admin'), wrap((req, res) => {
  // Process in batches to avoid OOM on large audit logs
  const BATCH = 5000;
  let batchOffset = 0, totalRows = 0;
  let prevHash = '0';
  let valid = 0, broken = 0, preChain = 0, firstBreak = null;
  const batchStmt = db.prepare('SELECT id,time,actor,action,target,detail,ip,hash FROM audit_log ORDER BY id ASC LIMIT ? OFFSET ?');
  let rows;
  do {
    rows = batchStmt.all(BATCH, batchOffset);
    batchOffset += rows.length;
    totalRows += rows.length;
  for(const row of rows){
    if(!row.hash){ preChain++; continue; } // pre-chain entries have no hash — tracked separately
    const payload = [prevHash, row.time, row.actor||'system', row.action, row.target||'', row.detail||'', row.ip||''].join('|');
    const expected = crypto.createHmac('sha256', _auditHmacKey)
      .update(payload).digest('hex').substring(0, 32);
    if(expected === row.hash){ valid++; } else {
      broken++;
      if(!firstBreak) firstBreak = { id: row.id, time: row.time, expected, actual: row.hash };
    }
    prevHash = row.hash;
  }
  } while(rows.length === BATCH);
  res.json({
    total: totalRows, valid, broken, preChain,
    integrity: broken === 0 ? 'VERIFIED' : 'TAMPERED',
    firstBreak: firstBreak || null
  });
}));

// Ensure at least one admin user exists on startup
try{ ensureDefaultAdmin(); }catch(e){ console.error("ensureDefaultAdmin failed:", e.message); }


// ── Helpers ───────────────────────────────────────────────────────────────────
const parse    = rows => rows.map(r => JSON.parse(r.data));
const parseOne = row  => row ? JSON.parse(row.data) : null;
const now      = ()   => Date.now();

function wrap(fn) {
  return (req, res) => {
    try {
      const result = fn(req, res);
      // Handle async route handlers — catch rejected promises
      if(result && typeof result.catch === 'function'){
        result.catch(e => {
          console.error('[ERROR]', req.method, req.path, e.message);
          if(!res.headersSent) res.status(500).json({ error: 'Internal server error' });
        });
      }
    }
    catch (e) {
      console.error('[ERROR]', req.method, req.path, e.message);
      if(!res.headersSent) res.status(500).json({ error: 'Internal server error' }); // don't leak stack traces
    }
  };
}

function upsertInc(inc) {
  q.upsertInc.run(
    inc.id, JSON.stringify(inc),
    inc.createdAt || now(), now(),
    inc.status || 'open', inc.severity || 'high',
    inc.analyst || '', inc.playbookId || ''
  );
}

function upsertCaseRecord(c) {
  q.upsertCase.run(
    c.id, JSON.stringify(c),
    c.createdAt || now(), now(),
    c.status || 'new', c.severity || 'high',
    c.category || 'other', c.analyst || '', c.tlp || 'AMBER'
  );
}

function nextCaseId() {
  // Atomic: called inside a transaction or with immediate retry on conflict
  const year = new Date().getFullYear();
  const prefix = 'CASE-' + year + '-';
  const row = db.prepare("SELECT id FROM cases WHERE id LIKE ? ORDER BY id DESC LIMIT 1").get(prefix + '%');
  const seq = row ? parseInt(row.id.split('-')[2]) + 1 : 1;
  // Add random suffix to avoid collisions under concurrent requests
  const candidate = prefix + String(seq).padStart(4, '0');
  // Check if it already exists — if so, increment
  const exists = db.prepare("SELECT 1 FROM cases WHERE id=?").get(candidate);
  if(exists) return prefix + String(seq + 1).padStart(4, '0');
  return candidate;
}

// ── INCIDENT ROUTES ───────────────────────────────────────────────────────────
app.get('/api/incidents', requireAuth, wrap((req, res) => {
  res.json(parse(q.allInc.all()));
}));

app.get('/api/incidents/:id', requireAuth, wrap((req, res) => {
  const row = q.getInc.get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Incident not found' });
  res.json(parseOne(row));
}));

app.put('/api/incidents/:id', requireWrite, wrap((req, res) => {
  const inc = req.body;
  if (!inc?.id) return res.status(400).json({ error: 'Missing id in body' });
  if (inc.id !== req.params.id) return res.status(400).json({ error: 'ID mismatch between URL and body' });
  // Read previous state for notification diffing
  const prevRow = q.getInc.get(inc.id);
  const prevInc = prevRow ? JSON.parse(prevRow.data) : null;
  upsertInc(inc);
  // System audit log
  const actorUser = getUserById(req.session?.userId);
  const actorName = actorUser?.username||'system';
  if(!prevInc){
    writeAudit(actorName, 'incident.create', inc.id, `Created incident: ${inc.name} (${inc.severity})`, getClientIp(req));
  } else if(prevInc.status !== 'closed' && inc.status === 'closed'){
    writeAudit(actorName, 'incident.close', inc.id, `Closed incident: ${inc.name}`, getClientIp(req));
  } else if(prevInc.analyst !== inc.analyst && inc.analyst){
    writeAudit(actorName, 'incident.assign', inc.id, `Assigned to ${inc.analyst}`, getClientIp(req));
  }
  // Fire notifications async — never block the save response
  if(prevInc){
    if(prevInc.analyst !== inc.analyst && inc.analyst)
      triggerNotifications(inc, 'assigned').catch(()=>{});
    if(prevInc.status !== 'closed' && inc.status === 'closed')
      triggerNotifications(inc, 'closed').catch(()=>{});
  } else if(inc.analyst){
    triggerNotifications(inc, 'assigned').catch(()=>{});
  }
  res.json({ ok: true });
}));

app.delete('/api/incidents/:id', requireWrite, wrap((req, res) => {
  const incRow = q.getInc.get(req.params.id);
  const incName = incRow ? (JSON.parse(incRow.data).name||req.params.id) : req.params.id;
  q.delInc.run(req.params.id);
  const actor = getUserById(req.session?.userId);
  writeAudit(actor?.username||'system', 'incident.delete', req.params.id, `Deleted: ${incName}`, getClientIp(req));
  res.json({ ok: true });
}));

app.post('/api/incidents/bulk', requireWrite, wrap((req, res) => {
  const incs = req.body;
  if (!Array.isArray(incs)) return res.status(400).json({ error: 'Expected array' });
  if (incs.length > MAX_BULK) return res.status(400).json({ error: `Max ${MAX_BULK} records per bulk call` });
  db.exec('BEGIN');
  try {
    for (const inc of incs) upsertInc(inc);
    db.exec('COMMIT');
  } catch(e) {
    try{ db.exec('ROLLBACK'); }catch(re){ /* already rolled back */ }
    throw e;
  }
  res.json({ ok: true, count: incs.length });
}));

// ── SIEM Ingest — auto-create incident from external alert ─────────────────
// POST /api/incidents/ingest  (uses x-ingest-key header OR session token)
// Accepts: { name, severity, playbookId, analyst, notes, iocs, source, externalId }
// Returns: { ok, id, incident }
app.post('/api/incidents/ingest', ingestRateLimit, (req, res) => {
  // Auth: accept either a session token OR a dedicated ingest API key
  const sessionToken = req.headers['x-session-token'];
  const ingestKey    = req.headers['x-ingest-key'];
  const configuredKey = getSetting('ingest_api_key', '');

  let authed = false;
  if(sessionToken && validSession(sessionToken)) authed = true;
  if(ingestKey && configuredKey){
    const a = Buffer.from(ingestKey, 'utf8'), b = Buffer.from(configuredKey, 'utf8');
    if(a.length === b.length && crypto.timingSafeEqual(a, b)) authed = true;
  }

  if(!authed) return res.status(401).json({ error: 'Unauthorized — provide x-session-token or x-ingest-key' });

  const { name, severity, playbookId, analyst, notes, iocs, source, externalId } = req.body || {};
  if(!name) return res.status(400).json({ error: 'name is required' });
  if(String(name).length > 500) return res.status(400).json({ error: 'name must be 500 characters or fewer' });
  if(notes && String(notes).length > 50000) return res.status(400).json({ error: 'notes must be 50000 characters or fewer' });
  if(Array.isArray(iocs) && iocs.length > 200) return res.status(400).json({ error: 'Maximum 200 IOCs per ingest' });

  // Find matching playbook — try exact ID, then fuzzy name match
  const allPbs = parse(q.allPb.all());
  let pb = allPbs.find(p => p.id === playbookId);
  if(!pb && playbookId){
    pb = allPbs.find(p => p.name.toLowerCase().includes(playbookId.toLowerCase()));
  }
  if(!pb) pb = allPbs.find(p => p.id === 'ransomware') || allPbs[0]; // fallback

  const allowedSev = ['critical','high','medium','low'];
  const sev = allowedSev.includes(severity) ? severity : 'high';

  const incId = 'INC-' + Date.now().toString(36).toUpperCase();
  const now_ts = Date.now();

  const inc = {
    id: incId,
    name: String(name).trim(),
    playbookId: pb ? pb.id : (playbookId || 'ransomware'),
    severity: sev,
    status: 'open',
    analyst: analyst || '',
    createdAt: now_ts,
    currentNode: pb ? pb.startNode : 'start',
    history: [],
    notes: notes ? [{ id: now_ts, step: 'ingest', text: String(notes), analyst: 'System', timestamp: now_ts }] : [],
    iocs: Array.isArray(iocs) ? iocs.map((v, i) => ({
      id: now_ts + i,
      type: v.type || 'IP',
      value: String(v.value || v),
      step: 'ingest'
    })) : [],
    attachments: [],
    checklistState: {},
    auditLog: [{
      time: now_ts,
      action: 'Incident created via ingest',
      detail: `Source: ${source || 'API'} ${externalId ? '| Ref: '+externalId : ''}`,
      type: 'create',
      by: 'System'
    }],
    ingestSource: source || 'API',
    externalId: externalId || null
  };

  upsertInc(inc);

  // Fire assignment notification if analyst set
  if(inc.analyst){
    triggerNotifications(inc, 'assigned').catch(()=>{});
  }

  console.log(`  [INGEST] Created ${incId} from ${source||'API'} — severity:${sev} playbook:${inc.playbookId}`);
  res.status(201).json({ ok: true, id: incId, incident: inc });
});

// Admin: unlock a locked account
app.post('/api/auth/unlock/:username', requireRole('admin'), wrap((req, res) => {
  const username = req.params.username;
  clearFailedLogins(username);
  const actor = getUserById(req.session?.userId);
  writeAudit(actor?.username||'admin', 'auth.unlock', username, `Unlocked account: ${username}`, getClientIp(req));
  res.json({ ok: true });
}));

// Admin: get lockout status for all users
app.get('/api/auth/lockouts', requireRole('admin'), wrap((req, res) => {
  const now = Date.now();
  const locked = [];
  for(const [key, entry] of _loginAttempts){
    if(entry.lockedUntil && now < entry.lockedUntil){
      locked.push({ username: key, lockedUntil: entry.lockedUntil, attempts: entry.count });
    }
  }
  res.json({ locked });
}));

// ── SIEM CASES API ────────────────────────────────────────────────────────────
// SIEM Case endpoints for Detection & Response Library

app.get('/api/siem-cases', requireAuth, wrap((req, res) => {
  // Get all SIEM cases for the user (analysts see all, read-only see all, admin sees all)
  try {
    const rows = db.prepare('SELECT * FROM siem_cases ORDER BY opened_at DESC').all();
    const cases = rows.map(row => ({
      ...JSON.parse(row.case_data),
      id: row.id,
      linkedRuleId: row.linked_rule_id,
      severity: row.severity,
      status: row.status,
      analyst: row.analyst,
      openedAt: row.opened_at,
      closedAt: row.closed_at
    }));
    res.json(cases);
  } catch (e) {
    // Table doesn't exist yet, return empty array
    res.json([]);
  }
}));

app.get('/api/siem-cases/:id', requireAuth, wrap((req, res) => {
  try {
    const row = db.prepare('SELECT * FROM siem_cases WHERE id = ?').get(req.params.id);
    if (!row) return res.status(404).json({ error: 'Case not found' });
    
    const caseData = {
      ...JSON.parse(row.case_data),
      id: row.id,
      linkedRuleId: row.linked_rule_id,
      severity: row.severity,
      status: row.status,
      analyst: row.analyst,
      openedAt: row.opened_at,
      closedAt: row.closed_at
    };
    
    res.json(caseData);
  } catch (e) {
    res.status(500).json({ error: 'Database error' });
  }
}));

app.put('/api/siem-cases/:id', requireWrite, wrap((req, res) => {
  const caseData = req.body;
  if (!caseData?.id) return res.status(400).json({ error: 'Missing case ID' });
  if (caseData.id !== req.params.id) return res.status(400).json({ error: 'ID mismatch' });
  
  try {
    const { id, linkedRuleId, severity, status, analyst, openedAt, closedAt, ...extraData } = caseData;

    // Ensure all parameters are properly typed for SQLite
    const sanitizedId = String(id || '');
    const sanitizedLinkedRuleId = String(linkedRuleId || '');
    const sanitizedSeverity = String(severity || 'medium');
    const sanitizedStatus = String(status || 'open');
    const sanitizedAnalyst = String(analyst || 'system');
    const sanitizedOpenedAt = Number(openedAt) || now();
    const sanitizedClosedAt = closedAt ? Number(closedAt) : null;
    const sanitizedCaseData = JSON.stringify(extraData || {});
    const updatedAt = now();

    const stmt = db.prepare(`
      INSERT INTO siem_cases
      (id, linked_rule_id, severity, status, analyst, opened_at, closed_at, case_data, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        linked_rule_id=excluded.linked_rule_id, severity=excluded.severity,
        status=excluded.status, analyst=excluded.analyst, opened_at=excluded.opened_at,
        closed_at=excluded.closed_at, case_data=excluded.case_data, updated_at=excluded.updated_at
    `);

    stmt.run(
      sanitizedId,
      sanitizedLinkedRuleId,
      sanitizedSeverity,
      sanitizedStatus,
      sanitizedAnalyst,
      sanitizedOpenedAt,
      sanitizedClosedAt,
      sanitizedCaseData,
      now(),
      updatedAt
    );
    
    const actor = getUserById(req.session?.userId);
    writeAudit(actor?.username||'system', 'siem-case.update', id, `Updated case: ${id}`, getClientIp(req));
    
    res.json({ ok: true });
  } catch (e) {
    console.error('SIEM case update error for id=' + (caseData?.id||'?') + ':', e.message);
    res.status(500).json({ error: 'Database error' });
  }
}));

app.post('/api/siem-cases', requireWrite, wrap((req, res) => {
  const caseData = req.body;
  if (!caseData?.id) return res.status(400).json({ error: 'Missing case ID' });
  
  try {
    const { id, linkedRuleId, severity, status, analyst, openedAt, closedAt, ...extraData } = caseData;
    
    // Ensure all parameters are properly typed for SQLite
    const sanitizedId = String(id || '');
    const sanitizedLinkedRuleId = String(linkedRuleId || '');
    const sanitizedSeverity = String(severity || 'medium');
    const sanitizedStatus = String(status || 'open');
    const sanitizedAnalyst = String(analyst || 'system');
    const sanitizedOpenedAt = Number(openedAt) || now();
    const sanitizedClosedAt = closedAt ? Number(closedAt) : null; // Critical: ensure null for SQLite
    const sanitizedCaseData = JSON.stringify(extraData || {});
    
    const stmt = db.prepare(`
      INSERT INTO siem_cases 
      (id, linked_rule_id, severity, status, analyst, opened_at, closed_at, case_data, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    
    const timestamp = now();
    stmt.run(
      sanitizedId,
      sanitizedLinkedRuleId,
      sanitizedSeverity,
      sanitizedStatus,
      sanitizedAnalyst,
      sanitizedOpenedAt,
      sanitizedClosedAt,
      sanitizedCaseData,
      timestamp,
      timestamp
    );
    
    const actor = getUserById(req.session?.userId);
    writeAudit(actor?.username||'system', 'siem-case.create', id, `Created case: ${id} (Rule: ${linkedRuleId})`, getClientIp(req));
    
    res.status(201).json({ ok: true });
  } catch (e) {
    console.error('SIEM case creation error for id=' + (caseData?.id||'?') + ':', e.message);
    res.status(500).json({ error: 'Database error' });
  }
}));

app.delete('/api/siem-cases/:id', requireWrite, wrap((req, res) => {
  try {
    const stmt = db.prepare('DELETE FROM siem_cases WHERE id = ?');
    const result = stmt.run(req.params.id);
    
    if (result.changes === 0) {
      return res.status(404).json({ error: 'Case not found' });
    }
    
    const actor = getUserById(req.session?.userId);
    writeAudit(actor?.username||'system', 'siem-case.delete', req.params.id, `Deleted case: ${req.params.id}`, getClientIp(req));
    
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'Database error' });
  }
}));

// SIEM Custom Rules API
app.get('/api/siem-rules/custom', requireAuth, wrap((req, res) => {
  try {
    const rows = db.prepare('SELECT * FROM siem_custom_rules ORDER BY created_at DESC').all();
    const rules = {};
    rows.forEach(row => {
      rules[row.id] = JSON.parse(row.rule_data);
    });
    res.json(rules);
  } catch (e) {
    // Table doesn't exist yet, return empty object
    res.json({});
  }
}));

app.put('/api/siem-rules/custom/:id', requireWrite, wrap((req, res) => {
  const ruleData = req.body;
  if (!ruleData?.id) return res.status(400).json({ error: 'Missing rule ID' });
  if (ruleData.id !== req.params.id) return res.status(400).json({ error: 'ID mismatch' });
  
  try {
    const timestamp = now();
    const author = getUserById(req.session?.userId)?.username || 'unknown';
    const existing = db.prepare('SELECT id FROM siem_custom_rules WHERE id=?').get(ruleData.id);

    const stmt = db.prepare(`
      INSERT OR REPLACE INTO siem_custom_rules
      (id, rule_data, author, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?)
    `);
    stmt.run(
      ruleData.id,
      JSON.stringify(ruleData),
      author,
      ruleData.created || timestamp,
      timestamp
    );

    const action = existing ? 'siem-rule.update' : 'siem-rule.create';
    writeAudit(author, action, ruleData.id, `${existing?'Updated':'Created'} custom rule: ${ruleData.name}`, getClientIp(req));

    res.json({ ok: true });
  } catch (e) {
    console.error('SIEM rule error for id=' + (ruleData?.id||'?') + ':', e.message);
    res.status(500).json({ error: 'Database error' });
  }
}));

app.delete('/api/siem-rules/custom/:id', requireWrite, wrap((req, res) => {
  const id = req.params.id;
  const existing = db.prepare('SELECT id FROM siem_custom_rules WHERE id=?').get(id);
  if(!existing) return res.status(404).json({ error: 'Rule not found' });
  db.prepare('DELETE FROM siem_custom_rules WHERE id=?').run(id);
  const author = getUserById(req.session?.userId)?.username || 'unknown';
  writeAudit(author, 'siem-rule.delete', id, `Deleted custom rule: ${id}`, getClientIp(req));
  res.json({ ok: true });
}));

// ── PLAYBOOK ROUTES ───────────────────────────────────────────────────────────
app.get('/api/playbooks', requireAuth, wrap((req, res) => {
  const result = {};
  parse(q.allPb.all()).forEach(pb => result[pb.id] = pb);
  res.json(result);
}));

const PLAYBOOK_MAX_BYTES = 512 * 1024; // 512 KB per playbook
const PLAYBOOK_ID_RE = /^[a-z0-9_][a-z0-9_-]{0,63}$/i;

function validatePlaybookShape(pb) {
  if (!pb || typeof pb !== 'object') return { field: 'body', error: 'Body must be a playbook object' };
  if (typeof pb.id !== 'string' || !PLAYBOOK_ID_RE.test(pb.id)) return { field: 'id', error: 'Invalid id (letters, digits, _ or -, 1-64 chars)' };
  if (typeof pb.name !== 'string' || !pb.name.trim() || pb.name.length > 200) return { field: 'name', error: 'name is required (1-200 chars)' };
  if (!Array.isArray(pb.phases) || pb.phases.length < 1) return { field: 'phases', error: 'phases must be a non-empty array' };
  if (!pb.nodes || typeof pb.nodes !== 'object' || Array.isArray(pb.nodes)) return { field: 'nodes', error: 'nodes must be an object' };
  const nodeIds = Object.keys(pb.nodes);
  if (nodeIds.length < 1) return { field: 'nodes', error: 'playbook must have at least one node' };
  if (typeof pb.startNode !== 'string' || !pb.startNode) return { field: 'startNode', error: 'startNode is required' };
  if (!pb.nodes[pb.startNode]) return { field: 'startNode', error: `startNode "${pb.startNode}" is not in nodes` };
  return null;
}

app.put('/api/playbooks/:id', requireWrite, wrap((req, res) => {
  const pb = req.body;
  if (!pb?.id) return res.status(400).json({ error: 'Missing id' });
  if (pb.id !== req.params.id) return res.status(400).json({ error: 'ID mismatch' });
  const shape = validatePlaybookShape(pb);
  if (shape) return res.status(400).json({ error: shape.error, field: shape.field });
  const serialized = JSON.stringify(pb);
  if (serialized.length > PLAYBOOK_MAX_BYTES) {
    return res.status(413).json({ error: `Playbook too large (${serialized.length} bytes, max ${PLAYBOOK_MAX_BYTES})` });
  }
  const existing = db.prepare('SELECT 1 FROM playbooks WHERE id=?').get(pb.id);
  q.upsertPb.run(pb.id, serialized, now());
  const actorUser = getUserById(req.session?.userId);
  writeAudit(actorUser?.username||'system', existing ? 'playbook.update' : 'playbook.create', pb.id,
    `${existing?'Updated':'Created'} playbook: ${pb.name||pb.id}`, getClientIp(req));
  res.json({ ok: true });
}));

app.delete('/api/playbooks/:id', requireWrite, wrap((req, res) => {
  const pbRow = q.allPb.all().find(r => JSON.parse(r.data).id === req.params.id);
  const pbName = pbRow ? (JSON.parse(pbRow.data).name||req.params.id) : req.params.id;
  q.delPb.run(req.params.id);
  const actorUser = getUserById(req.session?.userId);
  writeAudit(actorUser?.username||'system', 'playbook.delete', req.params.id,
    `Deleted playbook: ${pbName}`, getClientIp(req));
  res.json({ ok: true });
}));

app.post('/api/playbooks/bulk', requireWrite, wrap((req, res) => {
  const pbs = req.body;
  if (typeof pbs !== 'object' || Array.isArray(pbs)) return res.status(400).json({ error: 'Expected object' });
  const vals = Object.values(pbs);
  if (vals.length > MAX_BULK) return res.status(400).json({ error: `Max ${MAX_BULK} records per bulk call` });
  // Validate each playbook shape and size before committing anything
  for (const pb of vals) {
    const shape = validatePlaybookShape(pb);
    if (shape) return res.status(400).json({ error: `Invalid playbook "${pb?.id||'?'}": ${shape.error}`, field: shape.field, id: pb?.id });
    const serialized = JSON.stringify(pb);
    if (serialized.length > PLAYBOOK_MAX_BYTES) {
      return res.status(413).json({ error: `Playbook "${pb.id}" too large (${serialized.length} bytes, max ${PLAYBOOK_MAX_BYTES})`, id: pb.id });
    }
  }
  db.exec('BEGIN');
  try {
    for (const pb of vals) q.upsertPb.run(pb.id, JSON.stringify(pb), now());
    db.exec('COMMIT');
  } catch(e) {
    try{ db.exec('ROLLBACK'); }catch(re){ /* already rolled back */ }
    throw e;
  }
  res.json({ ok: true, count: vals.length });
}));

// ── TEAM ROUTES ───────────────────────────────────────────────────────────────
app.get('/api/team', requireAuth, wrap((req, res) => {
  res.json(parse(q.allTeam.all()));
}));

app.put('/api/team/:id', requireRole('admin'), wrap((req, res) => {
  const m = req.body;
  if (!m?.id) return res.status(400).json({ error: 'Missing id' });
  if (m.id !== req.params.id) return res.status(400).json({ error: 'ID mismatch' });
  q.upsertMbr.run(m.id, JSON.stringify(m), now());
  res.json({ ok: true });
}));

app.delete('/api/team/:id', requireRole('admin'), wrap((req, res) => {
  q.delMbr.run(req.params.id);
  res.json({ ok: true });
}));

app.post('/api/team/bulk', requireRole('admin'), wrap((req, res) => {
  const members = req.body;
  if (!Array.isArray(members)) return res.status(400).json({ error: 'Expected array' });
  if (members.length > MAX_BULK) return res.status(400).json({ error: `Max ${MAX_BULK} records per bulk call` });
  db.exec('BEGIN');
  try {
    for (const m of members) q.upsertMbr.run(m.id, JSON.stringify(m), now());
    db.exec('COMMIT');
  } catch(e) {
    try{ db.exec('ROLLBACK'); }catch(re){ /* already rolled back */ }
    throw e;
  }
  res.json({ ok: true, count: members.length });
}));

// ── HEALTH CHECK (prepared counts from startup, no re-prepare per request) ───
// ── Settings routes ──────────────────────────────────────────────────────────
app.get('/api/settings', requireAuth, wrap((req, res) => {
  // Return all settings (never expose raw secrets — only set/not-set flags)
  const keys = ['org_name','smtp_host','smtp_port','smtp_user','smtp_from',
                 'email_notifications_enabled','notif_case_created','notif_case_assigned','notif_case_closed','notif_sla_breach',
                 'sla_critical','sla_high','sla_medium','sla_low','sla_enabled'];
  const result = {};
  keys.forEach(k => { result[k] = getSetting(k, ''); });
  // Boolean flags for secrets — never expose the raw values
  result.vt_key_set        = getSetting('vt_key',       '').length > 0;
  result.abuseipdb_key_set = getSetting('abuseipdb_key','').length > 0;
  result.smtp_pass_set     = getSetting('smtp_pass',    '').length > 0;
  result.ingest_key_set    = getSetting('ingest_api_key','').length > 0;
  result.llm_provider       = getSetting('llm_provider', '');
  result.llm_api_key_set    = getSetting('llm_api_key', '').length > 0;
  result.llm_internal_ranges = getSetting('llm_internal_ranges', '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16');
  result.llm_internal_domain = getSetting('llm_internal_domain', '');
  res.json(result);
}));

app.put('/api/settings/:key', requireRole('admin'), wrap((req, res) => {
  const allowed = ['vt_key','abuseipdb_key','org_name','smtp_host','smtp_port','smtp_user','smtp_pass','smtp_from',
                   'email_notifications_enabled','notif_case_created','notif_case_assigned','notif_case_closed','notif_sla_breach',
                   'ingest_api_key','sla_critical','sla_high','sla_medium','sla_low','sla_enabled',
                   'llm_api_key','llm_provider','llm_internal_ranges','llm_internal_domain'];
  const key = req.params.key;
  if(!allowed.includes(key)) return res.status(400).json({ error: 'Unknown setting key' });
  const { value } = req.body;
  if(value === undefined) return res.status(400).json({ error: 'value required' });
  setSetting(key, String(value).trim());
  const actor = getUserById(req.session?.userId);
  const secrets = ['smtp_pass','vt_key','abuseipdb_key','ingest_api_key','llm_api_key'];
  const displayVal = secrets.includes(key) ? '***' : String(value).slice(0,60);
  writeAudit(actor?.username||'system', 'settings.change', key, `${key} = ${displayVal}`, getClientIp(req));
  res.json({ ok: true, key });
}));

// ── TOTP/MFA setup endpoints ─────────────────────────────────────────────────
// Generate TOTP secret and return setup URI (user must verify before it's activated)
app.post('/api/auth/totp/setup', requireAuth, wrap((req, res) => {
  const user = getUserById(req.session.userId);
  if(!user) return res.status(404).json({ error: 'User not found' });
  const secret = generateTOTPSecret();
  const org = getSetting('org_name','SOC Platform');
  const uri = getTOTPUri(secret, user.username, org);
  const secret32 = base32Encode(secret);
  // Store temporarily (encrypted, with expiry) — not activated until verified
  setSetting('totp_pending_'+user.id, encryptTotp(JSON.stringify({ secret, expires: Date.now() + 10 * 60 * 1000 })));
  res.json({ uri, secret: secret32, message: 'Scan the QR code in your authenticator app, then verify with a code' });
}));

// Verify TOTP code and activate MFA for the user
app.post('/api/auth/totp/verify', requireAuth, wrap((req, res) => {
  const user = getUserById(req.session.userId);
  if(!user) return res.status(404).json({ error: 'User not found' });
  const { code } = req.body || {};
  if(!code) return res.status(400).json({ error: 'Verification code required' });
  const pendingRaw = getSetting('totp_pending_'+user.id, '');
  if(!pendingRaw) return res.status(400).json({ error: 'No pending TOTP setup — call /api/auth/totp/setup first' });
  let pendingSecret;
  try{
    const decrypted = decryptTotp(pendingRaw);
    const parsed = JSON.parse(decrypted);
    if(parsed.expires && Date.now() > parsed.expires){
      setSetting('totp_pending_'+user.id, '');
      return res.status(400).json({ error: 'TOTP setup expired — please call /api/auth/totp/setup again' });
    }
    pendingSecret = parsed.secret;
  }catch(e){
    // Legacy format fallback (plain hex string)
    pendingSecret = decryptTotp(pendingRaw);
  }
  if(!pendingSecret) return res.status(400).json({ error: 'No pending TOTP setup — call /api/auth/totp/setup first' });
  if(!verifyTOTP(pendingSecret, String(code), user.id))
    return res.status(400).json({ error: 'Invalid code — try again. Make sure your authenticator clock is synced.' });
  // Activate: store encrypted secret on user record
  db.prepare('UPDATE users SET totp_secret=? WHERE id=?').run(encryptTotp(pendingSecret), user.id);
  setSetting('totp_pending_'+user.id, ''); // clear pending
  writeAudit(user.username, 'auth.mfa_enabled', null, 'TOTP/MFA enabled', getClientIp(req));
  res.json({ ok: true, message: 'MFA enabled successfully. You will need your authenticator code on every login.' });
}));

// Disable TOTP (requires current password for security)
app.post('/api/auth/totp/disable', requireAuth, wrap((req, res) => {
  const { password } = req.body || {};
  if(!password) return res.status(400).json({ error: 'Current password required to disable MFA' });
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(req.session.userId);
  if(!user) return res.status(404).json({ error: 'User not found' });
  if(!verifyPass(password, user.password_hash))
    return res.status(400).json({ error: 'Incorrect password' });
  db.prepare('UPDATE users SET totp_secret=NULL WHERE id=?').run(user.id);
  writeAudit(user.username, 'auth.mfa_disabled', null, 'TOTP/MFA disabled', getClientIp(req));
  res.json({ ok: true, message: 'MFA disabled.' });
}));

// Check MFA status for current user
app.get('/api/auth/totp/status', requireAuth, wrap((req, res) => {
  const user = db.prepare('SELECT totp_secret FROM users WHERE id=?').get(req.session.userId);
  res.json({ enabled: !!(user?.totp_secret) });
}));

// Admin: reset MFA for another user
app.post('/api/auth/totp/reset/:userId', requireRole('admin'), wrap((req, res) => {
  const target = db.prepare('SELECT id,username,totp_secret FROM users WHERE id=?').get(req.params.userId);
  if(!target) return res.status(404).json({ error: 'User not found' });
  if(!target.totp_secret) return res.status(400).json({ error: 'MFA is not enabled for this user' });
  db.prepare('UPDATE users SET totp_secret=NULL WHERE id=?').run(target.id);
  const actor = getUserById(req.session?.userId);
  writeAudit(actor?.username||'admin', 'auth.mfa_reset', target.username, `Admin reset MFA for ${target.username}`, getClientIp(req));
  res.json({ ok: true });
}));

// Change password (own password)
app.post('/api/auth/change-password', requireAuth, wrap((req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if(!currentPassword || !newPassword) return res.status(400).json({ error: 'Both passwords required' });
  const pwErr = validatePassword(newPassword);
  if(pwErr) return res.status(400).json({ error: pwErr });
  // Must use SELECT * here — getUserById omits password_hash for security
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(req.session.userId);
  if(!user) return res.status(404).json({ error: 'User not found' });
  if(!verifyPass(currentPassword, user.password_hash))
    return res.status(400).json({ error: 'Current password is incorrect' });
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hashPassNew(newPassword), user.id);
  // Invalidate all OTHER sessions for this user (keep current one alive)
  const currentToken = req.headers['x-session-token'];
  db.prepare('DELETE FROM sessions WHERE user_id=? AND id!=?').run(user.id, currentToken);
  writeAudit(user.username, 'auth.password_change', null, 'Password changed — other sessions revoked', getClientIp(req));
  res.json({ ok: true });
}));

// ── User management (Admin only) ──────────────────────────────────────────────
app.get('/api/users', requireAuth, wrap((req, res) => {
  const users = listUsers();
  if(req.session.role === 'admin'){
    // Admins get full details: email, MFA status, last login
    users.forEach(u => {
      u.email = getSetting('user_email_'+u.id, '');
      const mfa = db.prepare('SELECT totp_secret FROM users WHERE id=?').get(u.id);
      u.mfaEnabled = !!(mfa?.totp_secret);
    });
    res.json(users);
  } else {
    // Non-admins get minimal view: id, display name, role only
    res.json(users.map(u => ({ id: u.id, display_name: u.display_name, role: u.role })));
  }
}));

app.post('/api/users', requireRole('admin'), wrap((req, res) => {
  const { username, displayName, role, password, email } = req.body || {};
  if(!username||!displayName||!password) return res.status(400).json({ error: 'username, displayName, password required' });
  const pwErr2 = validatePassword(password);
  if(pwErr2) return res.status(400).json({ error: pwErr2 });
  const allowedRoles = ['admin','analyst','readonly'];
  const userRole = allowedRoles.includes(role) ? role : 'analyst';
  const id = 'u_' + crypto.randomBytes(6).toString('hex');
  try{
    db.prepare('INSERT INTO users(id,username,display_name,role,password_hash,created_at) VALUES(?,?,?,?,?,?)')
      .run(id, username.trim(), displayName.trim(), userRole, hashPassNew(password), Date.now());
    if(email){
      if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254)
        return res.status(400).json({ error: 'Invalid email format' });
      setSetting('user_email_'+id, email.trim());
    }

    // Auto-create matching team member so user appears in analyst dropdowns
    const colors = ['blue','purple','green','amber','teal','coral','red','gray'];
    const existingTeam = parse(q.allTeam.all());
    const colorId = colors[existingTeam.length % colors.length];
    const initials = displayName.trim().split(' ').map(w=>w[0]).join('').toUpperCase().slice(0,2);
    const roleLabel = userRole==='admin'?'SOC Admin':userRole==='readonly'?'Read Only':'SOC Analyst';
    const member = { id, name:displayName.trim(), role:roleLabel, initials, colorId, isMe:false };
    q.upsertMbr.run(id, JSON.stringify(member), Date.now());

    const actorUser = getUserById(req.session?.userId);
    writeAudit(actorUser?.username||'admin', 'user.create', username.trim(),
      `Created user ${displayName.trim()} (${userRole})`, getClientIp(req));
    res.json({ ok:true, id });
  }catch(e){
    if(e.message.includes('UNIQUE')) return res.status(409).json({ error: 'Username already exists' });
    throw e;
  }
}));

app.put('/api/users/:id', requireRole('admin'), wrap((req, res) => {
  const { displayName, role, email, password } = req.body || {};
  const user = getUserById(req.params.id);
  if(!user) return res.status(404).json({ error: 'User not found' });
  const allowedRoles = ['admin','analyst','readonly'];
  if(displayName) db.prepare('UPDATE users SET display_name=? WHERE id=?').run(displayName.trim(), user.id);
  if(role && allowedRoles.includes(role)) db.prepare('UPDATE users SET role=? WHERE id=?').run(role, user.id);
  if(password){
    const pwErr2 = validatePassword(password);
  if(pwErr2) return res.status(400).json({ error: pwErr2 });
    db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hashPassNew(password), user.id);
  }
  if(email !== undefined){
    if(email && (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254))
      return res.status(400).json({ error: 'Invalid email format' });
    setSetting('user_email_'+user.id, email.trim());
  }

  // If role changed, invalidate all sessions so user picks up new role on next login
  if(role && role !== user.role){
    deleteSessionsForUser(user.id);
  }

  const actorUser = getUserById(req.session?.userId);
  writeAudit(actorUser?.username||'admin', 'user.edit', user.username,
    `Edited user ${user.display_name}${role?' → role:'+role:''}${password?' (password changed)':''}`, getClientIp(req));

  // Sync team member if name or role changed
  if(displayName || role){
    try{
      const memberRow = q.allTeam.all().find(r => { try{ return JSON.parse(r.data).id===user.id; }catch(e){ return false; } });
      if(memberRow){
        const existing = JSON.parse(memberRow.data);
        const newRole  = role && allowedRoles.includes(role) ? role : user.role;
        const newName  = displayName ? displayName.trim() : user.display_name;
        const roleLabel = newRole==='admin'?'SOC Admin':newRole==='readonly'?'Read Only':'SOC Analyst';
        const initials  = newName.split(' ').map(w=>w[0]).join('').toUpperCase().slice(0,2);
        q.upsertMbr.run(user.id, JSON.stringify({...existing, name:newName, role:roleLabel, initials}), Date.now());
      }
    }catch(e){ console.error('[WARN] Team member sync failed:', e.message); }
  }

  res.json({ ok:true });
}));

app.delete('/api/users/:id', requireRole('admin'), wrap((req, res) => {
  if(req.params.id === req.session.userId)
    return res.status(400).json({ error: 'Cannot delete your own account' });
  const deletedUser = getUserById(req.params.id);
  db.prepare('UPDATE users SET active=0 WHERE id=?').run(req.params.id);
  q.delMbr.run(req.params.id);
  // Invalidate all sessions for this user
  deleteSessionsForUser(req.params.id);
  const actorUser = getUserById(req.session?.userId);
  writeAudit(actorUser?.username||'admin', 'user.delete', deletedUser?.username||req.params.id,
    `Removed user: ${deletedUser?.display_name||req.params.id}`, getClientIp(req));
  res.json({ ok:true });
}));

// ── Email settings + test ─────────────────────────────────────────────────────
app.post('/api/email/test', requireRole('admin'), wrap(async (req, res) => {
  const { to } = req.body || {};
  if(!to) return res.status(400).json({ error: 'to address required' });
  const org = getSetting('org_name','SOC Platform');
  const result = await sendEmail(to, `Test email from ${org}`,
    `<p>This is a test email from <strong>${org}</strong> SOC Platform.</p><p>If you received this, email notifications are configured correctly.</p>`);
  res.json(result);
}));

// Notification trigger — called after incident save
async function triggerNotifications(inc, eventType){
  if(getSetting('email_notifications_enabled','') !== '1'){ return; }
  const analyst = inc.analyst;
  // Find user by display_name match
  const users = listUsers();
  const assignedUser = users.find(u => u.display_name === analyst);
  if(!assignedUser) return;
  const org = getSetting('org_name','SOC Platform');
  if(eventType === 'assigned'){
    await notifyUser(assignedUser.id, inc,
      `[${org}] Incident Assigned: ${inc.id}`,
      `You have been assigned incident <strong>${inc.id} — ${inc.name}</strong>. Please log in to begin your response.`);
  } else if(eventType === 'closed'){
    await notifyUser(assignedUser.id, inc,
      `[${org}] Incident Closed: ${inc.id}`,
      `Incident <strong>${inc.id} — ${inc.name}</strong> has been closed. The full timeline is available in the platform.`);
  }
}

// Case notification trigger — called from POST/PUT /cases endpoints
async function triggerCaseNotification(c, eventType, prev){
  // Each event has its own per-event flag
  const flagMap = {
    created:  'notif_case_created',
    assigned: 'notif_case_assigned',
    closed:   'notif_case_closed',
    sla_breach: 'notif_sla_breach'
  };
  const flag = flagMap[eventType];
  if(!flag || getSetting(flag, '') !== '1') return;
  const analyst = c.analyst;
  if(!analyst) return;
  const users = listUsers();
  const assignedUser = users.find(u => u.display_name === analyst);
  if(!assignedUser) return;
  const email = getSetting('user_email_' + assignedUser.id, '');
  if(!email) return;
  const org = getSetting('org_name', 'SOC Platform');
  const subjectMap = {
    created:    `[${org}] New case: ${c.id} — ${c.title || ''}`,
    assigned:   `[${org}] Case assigned: ${c.id} — ${c.title || ''}`,
    closed:     `[${org}] Case closed: ${c.id} — ${c.title || ''}`,
    sla_breach: `[${org}] SLA BREACH: ${c.id} — ${c.title || ''}`
  };
  const bodyMap = {
    created:    `A new case has been opened and you are listed as the analyst. Severity: <strong>${escHtml(c.severity || '—')}</strong>. Log in to begin your response.`,
    assigned:   `You have been assigned case <strong>${escHtml(c.id)}</strong>. Severity: <strong>${escHtml(c.severity || '—')}</strong>. Log in to begin your response.`,
    closed:     `Case <strong>${escHtml(c.id)}</strong> has been closed. The full timeline and post-incident analysis are available in the platform.`,
    sla_breach: `Case <strong>${escHtml(c.id)}</strong> has exceeded its SLA target. Please review and update the case immediately. Severity: <strong>${escHtml(c.severity || '—')}</strong>.`
  };
  const meta = [
    `<div><strong>ID:</strong> ${escHtml(c.id)}</div>`,
    `<div><strong>Title:</strong> ${escHtml(c.title || '—')}</div>`,
    `<div><strong>Severity:</strong> ${escHtml(c.severity || '—')}</div>`,
    `<div><strong>Status:</strong> ${escHtml(c.status || '—')}</div>`,
    c.category ? `<div><strong>Category:</strong> ${escHtml(c.category)}</div>` : ''
  ].join('');
  const html = `<!DOCTYPE html><html><body style="font-family:-apple-system,Segoe UI,Arial,sans-serif;background:#F8F7F4;padding:20px;margin:0">
    <div style="max-width:600px;margin:0 auto">
      <div style="background:#fff;border:0.5px solid #E0DDD4;border-radius:10px;padding:24px">
        <h2 style="margin:0 0 4px;font-size:18px;color:#1A1A18">${subjectMap[eventType]}</h2>
        <div style="background:#F8F7F4;border-radius:6px;padding:12px;margin:12px 0;font-size:12px;color:#5A5955">${meta}</div>
        <p style="color:#5A5955;margin:0 0 16px">${bodyMap[eventType]}</p>
        <p style="color:#8A8880;font-size:12px;margin:0;border-top:1px solid #E0DDD4;padding-top:12px">
          Sent by ${org} SOC Platform. Log in to view the full case.
        </p>
      </div>
    </div>
  </body></html>`;
  await sendEmail(email, subjectMap[eventType], html).catch(err => console.error('[case-notif]', err.message || err));
}

// ── IOC Enrichment proxy (avoids CORS issues from browser) ───────────────────
app.get('/api/enrich', enrichRateLimit, requireAuth, wrap(async (req, res) => {
  const { type, value } = req.query;
  if(!type || !value) return res.status(400).json({ error: 'type and value required' });
  const allowedTypes = ['IP','Domain','Hash','URL'];
  if(!allowedTypes.includes(type)) return res.status(400).json({ error: 'type must be one of: ' + allowedTypes.join(', ') });
  if(String(value).length > 2048) return res.status(400).json({ error: 'value too long' });
  // Basic format validation per type
  if(type === 'IP' && !/^[\d.:a-fA-F]+$/.test(value)) return res.status(400).json({ error: 'Invalid IP format' });
  if(type === 'Domain' && !/^[a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(value)) return res.status(400).json({ error: 'Invalid domain format' });
  if(type === 'Hash' && !/^[a-fA-F0-9]{32,128}$/.test(value)) return res.status(400).json({ error: 'Invalid hash format' });

  const results = { type, value, sources: [] };
  
  try {
    // AbuseIPDB — free, no key needed for basic lookup via public API
    if(type === 'IP'){
      const abuseKey = getSetting('abuseipdb_key', process.env.ABUSEIPDB_KEY || '');
      if(abuseKey){
        const r = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`, {
          headers: { 'Key': abuseKey, 'Accept': 'application/json' },
          signal: AbortSignal.timeout(10000)
        });
        if(r.ok){
          const d = await r.json();
          results.sources.push({ name:'AbuseIPDB', score: d.data?.abuseConfidenceScore, country: d.data?.countryCode, isp: d.data?.isp, reports: d.data?.totalReports });
        }
      }
    }

    // VirusTotal — free tier, 4 req/min
    const vtKey = getSetting('vt_key', process.env.VT_KEY || '');
    if(vtKey){
      const vtType = type==='IP'?'ip_addresses':type==='Domain'?'domains':type==='Hash'?'files':type==='URL'?'urls':null;
      if(vtType){
        const encoded = type==='URL'?Buffer.from(value).toString('base64url'):encodeURIComponent(value);
        const r = await fetch(`https://www.virustotal.com/api/v3/${vtType}/${encoded}`, {
          headers:{'x-apikey': vtKey},
          signal: AbortSignal.timeout(10000)
        });
        if(r.ok){
          const d = await r.json();
          const stats = d.data?.attributes?.last_analysis_stats;
          if(stats) results.sources.push({ name:'VirusTotal', malicious: stats.malicious, suspicious: stats.suspicious, harmless: stats.harmless, undetected: stats.undetected });
        }
      }
    }

    if(results.sources.length === 0){
      results.note = 'No API keys configured. Set VT_KEY and/or ABUSEIPDB_KEY env vars to enable enrichment.';
    }
  } catch(e) {
    results.error = e.message;
  }
  
  res.json(results);
}));

// Reusable enrichment function for a single IOC
async function enrichIOC(type, value, timeoutMs){
  const to = timeoutMs || 8000;
  const results = { type, value, sources: [] };
  const allowedTypes = ['IP','Domain','Hash','URL'];
  if(!allowedTypes.includes(type)) return results;
  try {
    if(type === 'IP'){
      const abuseKey = getSetting('abuseipdb_key', process.env.ABUSEIPDB_KEY || '');
      if(abuseKey){
        const r = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`, {
          headers: { 'Key': abuseKey, 'Accept': 'application/json' }, signal: AbortSignal.timeout(to)
        });
        if(r.ok){ const d = await r.json(); results.sources.push({ name:'AbuseIPDB', score:d.data?.abuseConfidenceScore, country:d.data?.countryCode, isp:d.data?.isp, reports:d.data?.totalReports }); }
      }
    }
    const vtKey = getSetting('vt_key', process.env.VT_KEY || '');
    if(vtKey){
      const vtType = type==='IP'?'ip_addresses':type==='Domain'?'domains':type==='Hash'?'files':type==='URL'?'urls':null;
      if(vtType){
        const encoded = type==='URL'?Buffer.from(value).toString('base64url'):encodeURIComponent(value);
        const r = await fetch(`https://www.virustotal.com/api/v3/${vtType}/${encoded}`, {
          headers:{'x-apikey': vtKey}, signal: AbortSignal.timeout(to)
        });
        if(r.ok){ const d = await r.json(); const stats = d.data?.attributes?.last_analysis_stats; if(stats) results.sources.push({ name:'VirusTotal', malicious:stats.malicious, suspicious:stats.suspicious, harmless:stats.harmless, undetected:stats.undetected }); }
      }
    }
  } catch(e) { results.error = e.message; }
  return results;
}

// ── IR Copilot ──────────────────────────────────────────────────────────────

function parseCIDR(cidr){
  const [ip, bits] = cidr.trim().split('/');
  const parts = ip.split('.').map(Number);
  if(parts.length!==4 || parts.some(p=>isNaN(p)||p<0||p>255)) return null;
  const mask = bits ? (~0 << (32 - parseInt(bits))) >>> 0 : 0xFFFFFFFF;
  const net = ((parts[0]<<24)|(parts[1]<<16)|(parts[2]<<8)|parts[3]) >>> 0;
  return { net: net & mask, mask };
}

function isInternalIP(ip, ranges){
  const parts = ip.split('.').map(Number);
  if(parts.length!==4 || parts.some(p=>isNaN(p)||p<0||p>255)) return false;
  const num = ((parts[0]<<24)|(parts[1]<<16)|(parts[2]<<8)|parts[3]) >>> 0;
  return ranges.some(r => (num & r.mask) === r.net);
}

function isInternalHostname(hostname, internalDomain){
  if(!hostname) return false;
  const h = hostname.toLowerCase();
  if(h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if(!internalDomain) return false;
  const domains = internalDomain.split(',').map(d=>d.trim().toLowerCase()).filter(Boolean);
  return domains.some(d => h === d || h.endsWith('.'+d));
}

function buildSanitizationMap(caseObj, parsedRanges, internalDomain){
  const forward = new Map();
  const reverse = new Map();
  let ipCounter = 0, hostCounter = 0;

  function checkAndMap(value, type){
    if(!value || forward.has(value)) return;
    if(type === 'IP' && isInternalIP(value, parsedRanges)){
      ipCounter++;
      const ph = '[INTERNAL-IP-'+ipCounter+']';
      forward.set(value, ph);
      reverse.set(ph, value);
    } else if((type === 'Domain' || type === 'hostname') && isInternalHostname(value, internalDomain)){
      hostCounter++;
      const ph = '[INTERNAL-HOST-'+hostCounter+']';
      forward.set(value, ph);
      reverse.set(ph, value);
    }
  }

  (caseObj.iocs||[]).forEach(ioc => { checkAndMap(ioc.value, ioc.type); });
  (caseObj.affectedAssets||[]).forEach(a => {
    if(a.ip) checkAndMap(a.ip, 'IP');
    if(a.hostname) checkAndMap(a.hostname, 'hostname');
  });

  // Scan description and notes for any IP-like strings that match internal ranges
  const ipRegex = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g;
  const allText = [caseObj.description||'', ...(caseObj.notes||[]).map(n=>n.text||'')].join(' ');
  let m;
  while((m = ipRegex.exec(allText)) !== null){ checkAndMap(m[1], 'IP'); }

  return { forward, reverse };
}

function sanitizeText(text, forwardMap){
  if(!text || forwardMap.size === 0) return text||'';
  let result = text;
  for(const [orig, ph] of forwardMap){ result = result.split(orig).join(ph); }
  return result;
}

function desanitizeText(text, reverseMap){
  if(!text || reverseMap.size === 0) return text||'';
  let result = text;
  for(const [ph, orig] of reverseMap){ result = result.split(ph).join(orig); }
  return result;
}

function buildCopilotSystemPrompt(c, sanitizeFn, pb, node){
  const iocList = (c.iocs||[]).map(i => {
    let line = '- ['+i.type+'] '+sanitizeFn(i.value);
    if(i.enrichment){
      const e = i.enrichment;
      const parts = [];
      (e.sources||[]).forEach(s => {
        if(s.name==='VirusTotal') parts.push('VT: '+s.malicious+'/'+((s.malicious||0)+(s.suspicious||0)+(s.harmless||0)+(s.undetected||0))+' malicious'+(s.malicious>0?' (MALICIOUS)':s.suspicious>0?' (SUSPICIOUS)':' (CLEAN)'));
        if(s.name==='AbuseIPDB') parts.push('AbuseIPDB: '+s.score+'% abuse confidence, '+s.reports+' reports'+(s.country?', '+s.country:'')+(s.isp?', '+s.isp:''));
      });
      if(parts.length) line += ' — ENRICHMENT: '+parts.join(' | ');
    }
    return line;
  }).join('\n') || 'None';
  const assetList = (c.affectedAssets||[]).map(a => '- '+sanitizeFn(a.hostname||'')+' ('+sanitizeFn(a.ip||'')+') ['+a.type+'] '+a.criticality).join('\n') || 'None';
  const allNotes = (c.notes||[]).map(n => '- ['+new Date(n.timestamp||0).toLocaleString('en-GB',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'})+'] '+sanitizeFn(n.text||'')).join('\n') || 'None';
  const tlEntries = (c.timeline||[]).slice(-15).map(t => '- ['+new Date(t.timestamp||0).toLocaleString('en-GB',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'})+'] '+sanitizeFn(t.action||'')+( t.detail?' — '+sanitizeFn(t.detail):'')).join('\n') || 'None';
  const taskList = (c.tasks||[]).map(t => '- ['+(t.status==='done'?'DONE':'TODO')+'] '+sanitizeFn(t.title||'')+(t.assignee?' ('+t.assignee+')':'')).join('\n') || 'None';
  const evidenceList = (c.evidence||[]).map(e => '- ['+e.type+'] '+sanitizeFn(e.description||'')+(e.hash?' SHA256:'+e.hash.slice(0,16)+'…':'')).join('\n') || 'None';
  const pbStep = node ? 'Phase: '+(node.phase||'')+ ' | Step: '+(node.title||'') + (node.desc ? '\nDescription: '+sanitizeFn(node.desc) : '') : 'No playbook linked';
  const mitre = [(c.attackTactics||[]).map(t=>'Tactic: '+t).join(', '),(c.attackTechniques||[]).map(t=>'Technique: '+t).join(', ')].filter(Boolean).join(' | ') || 'None mapped';

  return `You are an expert Incident Response analyst with deep knowledge of NIST SP 800-61 (Computer Security Incident Handling Guide). You are assisting a SOC analyst with an active investigation. You have access to the full case data including enrichment results from VirusTotal and AbuseIPDB.

CURRENT CASE CONTEXT:
- Case ID: ${c.id}
- Title: ${sanitizeFn(c.title||'')}
- Severity: ${c.severity||'unknown'}
- Category: ${c.category||'unknown'}
- Status: ${c.status||'new'}
- Analyst: ${c.analyst||'unassigned'}
- TLP: ${c.tlp||'AMBER'}
- Description: ${sanitizeFn(c.description||'No description')}

INDICATORS OF COMPROMISE (${(c.iocs||[]).length}):
${iocList}

AFFECTED ASSETS:
${assetList}

MITRE ATT&CK MAPPING:
${mitre}

CURRENT PLAYBOOK STEP:
${pbStep}

INVESTIGATION TIMELINE (recent):
${tlEntries}

TASKS:
${taskList}

EVIDENCE COLLECTED:
${evidenceList}

ANALYST NOTES:
${allNotes}

Note: Some internal IP addresses and hostnames have been replaced with placeholders like [INTERNAL-IP-1] or [INTERNAL-HOST-1] for security. Treat these as internal network assets and reference them by their placeholder names.

Provide actionable, specific guidance. Reference NIST 800-61 phases where relevant. Suggest concrete next steps, commands to run, or artifacts to collect. When analyzing IOCs, use the enrichment data provided above. Be concise but thorough.`;
}

async function callLLM(provider, apiKey, systemPrompt, messages){
  if(provider === 'anthropic'){
    const r = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'x-api-key': apiKey, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
      body: JSON.stringify({
        model: 'claude-sonnet-4-20250514',
        max_tokens: 1024,
        system: systemPrompt,
        messages: messages.map(m => ({ role: m.role, content: m.content }))
      }),
      signal: AbortSignal.timeout(30000)
    });
    if(!r.ok){
      const err = await r.json().catch(()=>({}));
      if(r.status===401) throw new Error('Invalid API key — check your Anthropic key in Settings');
      if(r.status===429) throw new Error('Rate limited by Anthropic — wait a moment and try again');
      throw new Error(err.error?.message || 'Anthropic API error: '+r.status);
    }
    const data = await r.json();
    return data.content?.[0]?.text || '';
  } else if(provider === 'openai'){
    const r = await fetch('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer '+apiKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: 'gpt-4o',
        max_tokens: 1024,
        messages: [{ role: 'system', content: systemPrompt }, ...messages.map(m => ({ role: m.role, content: m.content }))]
      }),
      signal: AbortSignal.timeout(30000)
    });
    if(!r.ok){
      const err = await r.json().catch(()=>({}));
      if(r.status===401) throw new Error('Invalid API key — check your OpenAI key in Settings');
      if(r.status===429) throw new Error('Rate limited by OpenAI — wait a moment and try again');
      throw new Error(err.error?.message || 'OpenAI API error: '+r.status);
    }
    const data = await r.json();
    return data.choices?.[0]?.message?.content || '';
  } else if(provider === 'gemini'){
    const geminiModels = ['gemini-2.5-flash','gemini-2.5-pro','gemini-flash-latest'];
    const bodyPayload = JSON.stringify({
      systemInstruction: { parts: [{ text: systemPrompt }] },
      contents: messages.map(m => ({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: m.content }] }))
    });
    let lastErr = '';
    for(const model of geminiModels){
      const r = await fetch('https://generativelanguage.googleapis.com/v1beta/models/'+model+':generateContent?key='+apiKey, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: bodyPayload,
        signal: AbortSignal.timeout(45000)
      });
      if(r.ok){
        const data = await r.json();
        const text = data.candidates?.[0]?.content?.parts?.[0]?.text;
        if(text !== undefined && text !== null) return text;
      }
      const err = await r.json().catch(()=>({}));
      lastErr = err.error?.message || 'Gemini API error: '+r.status;
      console.error('[copilot][gemini] '+model+' Status:', r.status, lastErr.slice(0,200));
      if(r.status===400 && JSON.stringify(err).includes('API_KEY')) throw new Error('Invalid API key — check your Gemini key in Settings');
      if(r.status===429) throw new Error('Rate limited by Google — wait a moment and try again');
      continue;
    }
    throw new Error(lastErr || 'All Gemini models unavailable — try again later');
  }
  throw new Error('Unknown LLM provider: '+provider);
}

const copilotRateLimit = makeStrictLimit(15, 'IR Copilot');

app.post('/api/copilot/test', requireRole('admin'), wrap(async (req, res) => {
  const provider = getSetting('llm_provider', '');
  const apiKey = getSetting('llm_api_key', '');
  if(!provider) return res.status(400).json({ error: 'No LLM provider selected' });
  if(!apiKey) return res.status(400).json({ error: 'No API key configured' });
  try {
    const start = Date.now();
    const reply = await callLLM(provider, apiKey, 'You are a helpful assistant.', [{role:'user',content:'Respond with exactly: CONNECTION_OK'}]);
    const ms = Date.now() - start;
    const ok = reply && reply.includes('CONNECTION_OK');
    res.json({ ok:true, provider, responseTime:ms, message: ok ? 'Connection successful ('+ms+'ms)' : 'Connected but unexpected response' });
  } catch(e) {
    res.status(502).json({ error: e.message || 'Connection failed' });
  }
}));

app.post('/api/cases/:id/copilot', copilotRateLimit, requireWrite, wrap(async (req, res) => {
  const { message } = req.body || {};
  if(!message || typeof message !== 'string' || message.trim().length === 0)
    return res.status(400).json({ error: 'Message is required' });
  if(message.length > 2000)
    return res.status(400).json({ error: 'Message too long (max 2000 chars)' });

  const provider = getSetting('llm_provider', '');
  const apiKey = getSetting('llm_api_key', '');
  if(!provider || !apiKey)
    return res.status(400).json({ error: 'IR Copilot is not configured. Ask your administrator to set up an LLM provider in Settings > Integrations.' });

  const row = q.getCase?.get(req.params.id);
  if(!row) return res.status(404).json({ error: 'Case not found' });
  const c = parse([row])[0];
  if(c.status === 'closed')
    return res.status(400).json({ error: 'Copilot is disabled for closed cases. Reopen the case to continue.' });

  // Auto-enrich unenriched IOCs (max 5 per request to avoid delays)
  const enrichableTypes = ['IP','Domain','Hash','URL'];
  const unenriched = (c.iocs||[]).filter(i => !i.enrichment && enrichableTypes.includes(i.type));
  if(unenriched.length > 0){
    const toEnrich = unenriched.slice(0, 5);
    let enriched = 0;
    for(const ioc of toEnrich){
      try {
        const result = await enrichIOC(ioc.type, ioc.value, 3000);
        if(result.sources && result.sources.length > 0){
          ioc.enrichment = result;
          enriched++;
        }
      } catch(e) { /* skip failed enrichments */ }
    }
    if(enriched > 0){
      c.updatedAt = Date.now();
      upsertCaseRecord(c);
    }
  }

  // Build sanitization map
  const rangeStr = getSetting('llm_internal_ranges', '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16');
  const parsedRanges = rangeStr.split(',').map(r => parseCIDR(r.trim())).filter(Boolean);
  const internalDomain = getSetting('llm_internal_domain', '');
  const { forward, reverse } = buildSanitizationMap(c, parsedRanges, internalDomain);
  const san = (text) => sanitizeText(text, forward);

  // Build system prompt with playbook context
  let pbNode = null;
  if(c.linkedPlaybookId && c.currentNode){
    const pbRow = q.getPb?.get(c.linkedPlaybookId);
    if(pbRow){
      const pb = JSON.parse(pbRow.data);
      pbNode = pb.nodes?.[c.currentNode] || null;
    }
  }
  const systemPrompt = buildCopilotSystemPrompt(c, san, null, pbNode);

  // Build message history (last 20 + new)
  const chatHistory = (c.copilotChat || []).slice(-20);
  const llmMessages = chatHistory.map(m => ({ role: m.role, content: san(m.content) }));
  llmMessages.push({ role: 'user', content: san(message.trim()) });

  try {
    const reply = await callLLM(provider, apiKey, systemPrompt, llmMessages);
    const desanitizedReply = desanitizeText(reply, reverse);

    // Append to chat history
    c.copilotChat = c.copilotChat || [];
    c.copilotChat.push({ role: 'user', content: message.trim(), timestamp: Date.now() });
    c.copilotChat.push({ role: 'assistant', content: desanitizedReply, timestamp: Date.now() });
    if(c.copilotChat.length > 100) c.copilotChat = c.copilotChat.slice(-100);

    // Save case
    c.updatedAt = Date.now();
    upsertCaseRecord(c);

    const actor = getUserById(req.session?.userId);
    writeAudit(actor?.username||'system', 'case.copilot', c.id, 'IR Copilot query', getClientIp(req));

    res.json({ ok: true, reply: desanitizedReply, chatLength: c.copilotChat.length });
  } catch(e) {
    console.error('[copilot] LLM error:', e.message);
    res.status(502).json({ error: e.message || 'LLM request failed' });
  }
}));

app.delete('/api/cases/:id/copilot', requireWrite, wrap((req, res) => {
  const row = q.getCase?.get(req.params.id);
  if(!row) return res.status(404).json({ error: 'Case not found' });
  const c = parse([row])[0];
  c.copilotChat = [];
  c.updatedAt = Date.now();
  upsertCaseRecord(c);
  const actor = getUserById(req.session?.userId);
  writeAudit(actor?.username||'system', 'case.copilot_clear', c.id, 'Cleared copilot chat', getClientIp(req));
  res.json({ ok: true });
}));

// Public liveness probe — no sensitive info
app.get('/api/health', wrap((req, res) => {
  res.json({ status: 'ok' });
}));

// Detailed stats — admin only
app.get('/api/health/stats', requireRole('admin'), wrap((req, res) => {
  res.json({
    status:  'ok',
    counts:  {
      incidents: q.countInc.get().c,
      playbooks: q.countPb.get().c,
      team:      q.countTeam.get().c,
      cases:     q.countCases.get().c
    },
    uptime:  Math.floor(process.uptime()) + 's'
  });
}));

// ── UNIFIED CASE MANAGEMENT API ──────────────────────────────────────────────
// Stats endpoint MUST be before :id to avoid matching "stats" as a case ID
app.get('/api/cases/stats', requireAuth, wrap((req, res) => {
  const all = parse(q.allCases.all());
  const open = all.filter(c => c.status !== 'closed');
  const closed = all.filter(c => c.status === 'closed');
  const byStatus = {}, byCategory = {}, bySeverity = {}, byAnalyst = {};
  all.forEach(c => {
    byStatus[c.status] = (byStatus[c.status] || 0) + 1;
    byCategory[c.category || 'other'] = (byCategory[c.category || 'other'] || 0) + 1;
    bySeverity[c.severity || 'high'] = (bySeverity[c.severity || 'high'] || 0) + 1;
    const a = c.analyst || 'Unassigned';
    if (!byAnalyst[a]) byAnalyst[a] = { total: 0, open: 0, closed: 0, mttrSum: 0, mttrCount: 0 };
    byAnalyst[a].total++;
    if (c.status === 'closed') {
      byAnalyst[a].closed++;
      if (c.closedAt && c.createdAt) { byAnalyst[a].mttrSum += c.closedAt - c.createdAt; byAnalyst[a].mttrCount++; }
    } else { byAnalyst[a].open++; }
  });
  const withMTTR = closed.filter(c => c.closedAt && c.createdAt);
  const avgMTTR = withMTTR.length ? withMTTR.reduce((a, c) => a + (c.closedAt - c.createdAt), 0) / withMTTR.length : 0;
  const withMTTD = all.filter(c => c.detectedAt && c.createdAt);
  const avgMTTD = withMTTD.length ? withMTTD.reduce((a, c) => a + Math.abs(c.detectedAt - c.createdAt), 0) / withMTTD.length : 0;
  const withMTTA = all.filter(c => c.acknowledgedAt && c.createdAt);
  const avgMTTA = withMTTA.length ? withMTTA.reduce((a, c) => a + (c.acknowledgedAt - c.createdAt), 0) / withMTTA.length : 0;
  const fp = closed.filter(c => c.classification === 'false_positive').length;
  const fpRate = closed.length ? Math.round(fp / closed.length * 100) : 0;
  const attackFreq = {};
  all.forEach(c => { (c.attackTechniques || []).forEach(t => { attackFreq[t] = (attackFreq[t] || 0) + 1; }); });
  res.json({ total: all.length, open: open.length, closed: closed.length, byStatus, byCategory, bySeverity, byAnalyst, avgMTTR, avgMTTD, avgMTTA, fpRate, attackFreq });
}));

app.get('/api/cases', requireAuth, wrap((req, res) => {
  res.json(parse(q.allCases.all()));
}));

app.get('/api/cases/:id', requireAuth, wrap((req, res) => {
  const row = q.getCase.get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Case not found' });
  res.json(parseOne(row));
}));

// ── Case validation helpers ──────────────────────────────────────────────────
const CASE_MAX_BYTES = 512 * 1024;
const CASE_STATUSES = new Set(['new','triage','investigating','contained','eradicated','recovered','closed']);
const INVESTIGATION_ANSWERS = new Set(['yes','no','']);
// Lifecycle timestamps the server stamps on status transitions. Client-supplied values for these
// fields are ignored to prevent clients from faking SLA metrics.
const LIFECYCLE_TS_MAP = {
  triage: 'triagedAt', investigating: 'acknowledgedAt', contained: 'containedAt',
  eradicated: 'eradicatedAt', recovered: 'recoveredAt', closed: 'closedAt'
};

function getTeamMemberNames() {
  try {
    return new Set(parse(q.allTeam.all()).map(m => m?.name).filter(Boolean));
  } catch(e) { return new Set(); }
}

function validateCaseShape(c, { forUpdate = false } = {}) {
  if (!c || typeof c !== 'object') return { field: 'body', error: 'Body must be a case object' };
  if (typeof c.title !== 'string' || !c.title.trim()) return { field: 'title', error: 'Title is required' };
  if (c.title.length > 500) return { field: 'title', error: 'Title must be 500 characters or fewer' };
  if (c.status !== undefined && c.status !== null && !CASE_STATUSES.has(c.status)) {
    return { field: 'status', error: 'Invalid status' };
  }
  if (c.analyst !== undefined && c.analyst !== null && c.analyst !== '') {
    const names = getTeamMemberNames();
    if (!names.has(c.analyst)) return { field: 'analyst', error: 'Analyst must be a current team member or empty' };
  }
  if (c.investigationProgress && typeof c.investigationProgress === 'object') {
    for (const v of Object.values(c.investigationProgress)) {
      if (v !== null && v !== undefined && !INVESTIGATION_ANSWERS.has(String(v))) {
        return { field: 'investigationProgress', error: 'Investigation answers must be "yes", "no", or empty' };
      }
    }
  }
  if (forUpdate && c.closedAt && c.createdAt && c.closedAt < c.createdAt) {
    return { field: 'closedAt', error: 'closedAt cannot be before createdAt' };
  }
  return null;
}

function checkCaseSize(c) {
  const serialized = JSON.stringify(c);
  if (serialized.length > CASE_MAX_BYTES) {
    return { error: `Case too large (${serialized.length} bytes, max ${CASE_MAX_BYTES})` };
  }
  return null;
}

app.post('/api/cases', requireWrite, wrap((req, res) => {
  const c = req.body;
  const shape = validateCaseShape(c, { forUpdate: false });
  if (shape) return res.status(400).json({ error: shape.error, field: shape.field });
  // Ignore client-supplied lifecycle timestamps on create — server is the source of truth
  for (const k of Object.values(LIFECYCLE_TS_MAP)) delete c[k];
  c.createdAt = now();
  c.updatedAt = now();
  c.status = c.status || 'new';
  c.severity = c.severity || 'high';
  c.category = c.category || 'other';
  c.tlp = c.tlp || 'AMBER';
  c.source = c.source || 'manual';
  c.iocs = c.iocs || [];
  c.affectedAssets = c.affectedAssets || [];
  c.relatedCases = c.relatedCases || [];
  c.evidence = c.evidence || [];
  c.timeline = c.timeline || [];
  c.notes = c.notes || [];
  c.communicationLog = c.communicationLog || [];
  c.tasks = c.tasks || [];
  c.actionItems = c.actionItems || [];
  c.attackTactics = c.attackTactics || [];
  c.attackTechniques = c.attackTechniques || [];
  const actor = getUserById(req.session?.userId);
  const actorName = actor?.username || 'system';
  c.reporter = c.reporter || actor?.display_name || actorName;
  c.analyst = c.analyst || '';
  c.timeline.push({ timestamp: now(), actor: actorName, action: 'Case created', detail: c.title + ' (' + c.severity + '/' + c.category + ')', phase: 'new' });
  const sz = checkCaseSize(c);
  if (sz) return res.status(413).json(sz);
  // Transaction: atomic ID generation + insert to prevent duplicate IDs
  db.exec('BEGIN');
  try {
    c.id = nextCaseId();
    upsertCaseRecord(c);
    db.exec('COMMIT');
  } catch(e) {
    try{ db.exec('ROLLBACK'); }catch(re){}
    throw e;
  }
  writeAudit(actorName, 'case.create', c.id, 'Created case: ' + c.title + ' (' + c.severity + '/' + c.category + ')', getClientIp(req));
  triggerCaseNotification(c, 'created').catch(()=>{});
  if(c.analyst) triggerCaseNotification(c, 'assigned').catch(()=>{});
  res.status(201).json(c);
}));

app.put('/api/cases/:id', requireWrite, wrap((req, res) => {
  const c = req.body;
  if (!c?.id) return res.status(400).json({ error: 'Missing id in body' });
  if (c.id !== req.params.id) return res.status(400).json({ error: 'ID mismatch' });
  const prevRow = q.getCase.get(c.id);
  const prev = prevRow ? JSON.parse(prevRow.data) : null;
  // Closed-case immutability: reject edits once status is closed. Reopening is allowed
  // (status changes to something other than 'closed').
  if (prev && prev.status === 'closed' && c.status === 'closed') {
    return res.status(403).json({ error: 'This case is closed and immutable. Reopen it first to make edits.' });
  }
  const shape = validateCaseShape(c, { forUpdate: true });
  if (shape) return res.status(400).json({ error: shape.error, field: shape.field });
  c.updatedAt = now();
  // Lifecycle timestamps: always stamped by server on status transitions. Client-supplied values
  // for these fields are overwritten so SLA metrics can't be faked.
  if (prev && prev.status !== c.status && LIFECYCLE_TS_MAP[c.status]) {
    c[LIFECYCLE_TS_MAP[c.status]] = now();
  }
  // If a case is being reopened (away from closed), clear closedAt so a future re-close gets a
  // fresh timestamp — the existing client does this but we enforce it server-side.
  if (prev && prev.status === 'closed' && c.status !== 'closed') {
    c.closedAt = null;
  }
  // SLA breach detection — check if case has just crossed its SLA target
  // Only fires once per case (tracked via slaBreachNotified flag)
  if (prev && !c.slaBreachNotified && c.status !== 'closed' && c.createdAt) {
    const slaHours = parseInt(getSetting('sla_' + (c.severity || 'medium'), '24')) || 24;
    const slaMs = slaHours * 3600 * 1000;
    const age = now() - c.createdAt;
    if (age > slaMs) {
      c.slaBreachNotified = true;
      triggerCaseNotification(c, 'sla_breach').catch(()=>{});
    }
  }
  const sz = checkCaseSize(c);
  if (sz) return res.status(413).json(sz);
  upsertCaseRecord(c);
  const actor = getUserById(req.session?.userId);
  const actorName = actor?.username || 'system';
  if (!prev) {
    writeAudit(actorName, 'case.create', c.id, 'Created case: ' + c.title, getClientIp(req));
  } else if (prev.status !== c.status) {
    writeAudit(actorName, 'case.status', c.id, 'Status: ' + prev.status + ' → ' + c.status, getClientIp(req));
    // Fire closed notification when status transitions to closed
    if (c.status === 'closed') triggerCaseNotification(c, 'closed', prev).catch(()=>{});
  } else if (prev.analyst !== c.analyst && c.analyst) {
    writeAudit(actorName, 'case.assign', c.id, 'Assigned to ' + c.analyst, getClientIp(req));
    triggerCaseNotification(c, 'assigned', prev).catch(()=>{});
  }
  res.json({ ok: true });
}));

app.delete('/api/cases/:id', requireWrite, wrap((req, res) => {
  const caseRow = q.getCase.get(req.params.id);
  const caseTitle = caseRow ? (JSON.parse(caseRow.data).title || req.params.id) : req.params.id;
  q.delCase.run(req.params.id);
  const actor = getUserById(req.session?.userId);
  writeAudit(actor?.username || 'system', 'case.delete', req.params.id, 'Deleted: ' + caseTitle, getClientIp(req));
  res.json({ ok: true });
}));

app.post('/api/cases/:id/notes', requireWrite, wrap((req, res) => {
  const row = q.getCase.get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Case not found' });
  const c = JSON.parse(row.data);
  if (c.status === 'closed') return res.status(403).json({ error: 'Case is closed. Reopen it first to add notes.' });
  const actor = getUserById(req.session?.userId);
  const note = {
    id: 'note_' + crypto.randomBytes(4).toString('hex'),
    text: String(req.body.text || '').substring(0, 50000),
    author: actor?.display_name || actor?.username || 'system',
    timestamp: now(),
    editedAt: null
  };
  c.notes = c.notes || [];
  c.notes.push(note);
  c.updatedAt = now();
  upsertCaseRecord(c);
  writeAudit(actor?.username || 'system', 'case.note', c.id, 'Added note', getClientIp(req));
  res.json(note);
}));

app.post('/api/cases/:id/timeline', requireWrite, wrap((req, res) => {
  const row = q.getCase.get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Case not found' });
  const c = JSON.parse(row.data);
  if (c.status === 'closed') return res.status(403).json({ error: 'Case is closed. Reopen it first to add timeline entries.' });
  const actor = getUserById(req.session?.userId);
  const entry = {
    timestamp: req.body.timestamp || now(),
    actor: actor?.display_name || actor?.username || 'system',
    action: String(req.body.action || '').substring(0, 500),
    detail: String(req.body.detail || '').substring(0, 2000),
    phase: c.status || 'new'
  };
  c.timeline = c.timeline || [];
  c.timeline.push(entry);
  c.updatedAt = now();
  upsertCaseRecord(c);
  res.json(entry);
}));

// ── API 404 catch-all — return JSON, not HTML, for unknown API routes ────────
app.all('/api/*', (req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// ── Catch-all → serve SPA ─────────────────────────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ── FIX: Graceful shutdown ────────────────────────────────────────────────────
function shutdown(signal) {
  console.log(`\n  Received ${signal}. Closing database and shutting down...`);
  try { db.close(); } catch(e) { /* already closed */ }
  process.exit(0);
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT',  () => shutdown('SIGINT'));

// ── Start ─────────────────────────────────────────────────────────────────────
app.listen(PORT, HOST, () => {
  // Try to detect a usable LAN IP for the banner (best-effort)
  let lanIp = null;
  try {
    const nics = require('os').networkInterfaces();
    for(const name of Object.keys(nics)){
      for(const ni of nics[name]){
        if(ni.family === 'IPv4' && !ni.internal && ni.address){ lanIp = ni.address; break; }
      }
      if(lanIp) break;
    }
  } catch(e){}

  console.log('');
  console.log('  ╔════════════════════════════════════════════════════════════╗');
  console.log('  ║                  SOC Playbook Platform                     ║');
  console.log('  ╚════════════════════════════════════════════════════════════╝');
  console.log('');
  console.log(`  Listening on  : ${HOST}:${PORT}`);
  if(HOST === '0.0.0.0'){
    console.log(`  Local URL     : http://localhost:${PORT}`);
    if(lanIp) console.log(`  Network URL   : http://${lanIp}:${PORT}    <-- share with analysts`);
    else      console.log(`  Network URL   : http://<server-ip>:${PORT}    <-- share with analysts`);
  } else {
    console.log(`  URL           : http://${HOST}:${PORT}`);
  }
  console.log(`  Node          : ${process.version}`);
  console.log(`  Database      : ${DB_FILE}`);
  console.log('');
  console.log('  ┌──────────────────────────────────────────────────────────┐');
  console.log('  │ DEFAULT ADMIN LOGIN                                      │');
  console.log('  ├──────────────────────────────────────────────────────────┤');
  console.log('  │ Username : admin                                         │');
  if(process.env.SOC_PASSWORD){
    console.log('  │ Password : (from SOC_PASSWORD environment variable)      │');
  } else {
    console.log('  │ Password : soc2024                                       │');
    console.log('  │                                                          │');
    console.log('  │ >>> Change this password after first login <<<          │');
  }
  console.log('  └──────────────────────────────────────────────────────────┘');
  console.log('');
  console.log('  Press Ctrl+C to stop');
  console.log('');
});
