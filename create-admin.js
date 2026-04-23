/**
 * Emergency admin account creator
 * Run this if the default admin login doesn't work:
 *   node create-admin.js
 *   node create-admin.js myusername mypassword
 */
'use strict';
const { DatabaseSync } = require('node:sqlite');
const crypto = require('crypto');
const path   = require('path');

const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'soc_platform.db');
const username = process.argv[2] || 'admin';
const password = process.argv[3];
if(!password){
  console.error('\n  Usage: node create-admin.js [username] <password>');
  console.error('  Password is required — no default password for security.\n');
  process.exit(1);
}

function hashPassNew(p){
  const salt = crypto.randomBytes(16).toString('hex');
  const key  = crypto.scryptSync(p, salt, 64, { N: 16384, r: 8, p: 1 });
  return 'scrypt:' + salt + ':' + key.toString('hex');
}

const db = new DatabaseSync(DB_FILE);

// Ensure users table exists
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id           TEXT PRIMARY KEY,
    username     TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'analyst',
    password_hash TEXT NOT NULL,
    created_at   INTEGER NOT NULL DEFAULT (unixepoch() * 1000),
    last_login   INTEGER,
    active       INTEGER NOT NULL DEFAULT 1
  );
`);

// Ensure team table exists
db.exec(`
  CREATE TABLE IF NOT EXISTS team (
    id TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch() * 1000)
  );
`);

// Insert or reset the admin user
const id = 'admin_1';
db.prepare(`
  INSERT INTO users(id,username,display_name,role,password_hash,created_at,active)
  VALUES(?,?,?,?,?,?,1)
  ON CONFLICT(id) DO UPDATE SET
    username=excluded.username,
    display_name=excluded.display_name,
    role='admin',
    password_hash=excluded.password_hash,
    active=1
`).run(id, username, 'Administrator', 'admin', hashPassNew(password), Date.now());

// Ensure matching team member exists
const member = { id, name:'Administrator', role:'SOC Admin', initials:'AD', colorId:'red', isMe:false };
db.prepare(`
  INSERT INTO team(id,data,updated_at) VALUES(?,?,?)
  ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at
`).run(id, JSON.stringify(member), Date.now());

console.log(`\n✓ Admin account ready:`);
console.log(`  Username : ${username}`);
console.log(`  Password : (as provided)`);
console.log(`  Role     : admin`);
console.log(`\n  ⚠ Change this password immediately after first login.`);
console.log(`\nStart the server with: npm start\n`);

db.close();
