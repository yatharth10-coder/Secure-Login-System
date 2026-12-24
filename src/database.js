'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const session = require('express-session');
const { createHash } = require('node:crypto');
const digest = id => createHash('sha256').update(id).digest('hex');
function openDatabase(filename) {
  if (filename !== ':memory:') {
    fs.mkdirSync(path.dirname(filename), { recursive: true, mode: 0o700 });
    // Create new DB with restricted mode before SQLite opens it.
    try { fs.closeSync(fs.openSync(filename, 'wx', 0o600)); }
    catch (err) { if (err.code !== 'EEXIST') throw err; }
  }
  const db = new DatabaseSync(filename);
  db.exec(`PRAGMA journal_mode=WAL;
    PRAGMA foreign_keys=ON;
    PRAGMA busy_timeout=5000;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
      password_hash TEXT NOT NULL, mfa_secret TEXT, last_step INTEGER NOT NULL DEFAULT -1,
      auth_version INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS sessions (
      id_hash TEXT PRIMARY KEY, data TEXT NOT NULL, expires_at INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS idx_session_expiry ON sessions(expires_at);
  `);
  return db;
}
class SQLiteSessionStore extends session.Store {
  constructor(db, idleMs) {
    super(); this.db=db; this.idleMs=idleMs;
    this.timer=setInterval(()=>{try { this.db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now()); } catch {}},60000);
    this.timer.unref();
  }
  expiry(data) {
    return Math.min(Date.now()+this.idleMs, data.authAt ? data.authAt+8*3600000 : Infinity,
      data.pendingAt ? data.pendingAt+5*60000 : Infinity);
  }
  get(sid, cb) {
    try {
      const row=this.db.prepare('SELECT data FROM sessions WHERE id_hash=? AND expires_at>?').get(digest(sid),Date.now());
      cb(null,row ? JSON.parse(row.data) : null);
    } catch (e) { cb(e); }
  }
  set(sid,data,cb=()=>{}) {
    try {
      this.db.prepare('INSERT INTO sessions(id_hash,data,expires_at) VALUES(?,?,?) ON CONFLICT(id_hash) DO UPDATE SET data=excluded.data,expires_at=excluded.expires_at')
        .run(digest(sid),JSON.stringify(data),this.expiry(data)); cb(null);
    } catch(e){ cb(e); }
  }
  touch(sid,data,cb=()=>{}) {
    try {
      this.db.prepare('UPDATE sessions SET expires_at=? WHERE id_hash=? AND expires_at>?').run(this.expiry(data),digest(sid),Date.now()); cb(null);
    } catch(e){ cb(e); }
  }
  destroy(sid,cb=()=>{}) {
    try { this.db.prepare('DELETE FROM sessions WHERE id_hash=?').run(digest(sid)); cb(null); } catch(e){cb(e);}
  }
  close(){clearInterval(this.timer);}
}
module.exports={openDatabase, SQLiteSessionStore};
