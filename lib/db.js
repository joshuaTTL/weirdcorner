'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const SCHEMA = `
CREATE TABLE IF NOT EXISTS members (
  id TEXT PRIMARY KEY,            -- base64url(SHA-256(public key))
  handle TEXT NOT NULL UNIQUE,
  spki TEXT NOT NULL,             -- public key, base64url(SPKI DER)
  cred_id TEXT NOT NULL UNIQUE,   -- passkey credential ID
  created_at TEXT NOT NULL,
  is_root INTEGER NOT NULL DEFAULT 0,
  banned INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS vouches (
  id TEXT PRIMARY KEY,            -- base64url(SHA-256(statement))
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  issued_at TEXT NOT NULL,
  statement TEXT NOT NULL,        -- exact signed bytes
  authenticator_data TEXT NOT NULL,
  client_data_json TEXT NOT NULL,
  signature TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS vouches_issuer ON vouches (issuer);
CREATE INDEX IF NOT EXISTS vouches_subject ON vouches (subject);
CREATE TABLE IF NOT EXISTS revocations (
  id TEXT PRIMARY KEY,
  vouch_id TEXT NOT NULL,
  issuer TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  statement TEXT NOT NULL,
  authenticator_data TEXT NOT NULL,
  client_data_json TEXT NOT NULL,
  signature TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS nonces (
  nonce TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  member_id TEXT NOT NULL,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS threads (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  author TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_post_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  thread_id INTEGER NOT NULL,
  author TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL,
  removed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS posts_thread ON posts (thread_id);
`;

function openDb(file) {
  if (file !== ':memory:') fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
  db.exec(SCHEMA);
  const cache = new Map();
  const prep = (sql) => {
    if (!cache.has(sql)) cache.set(sql, db.prepare(sql));
    return cache.get(sql);
  };
  return {
    get: (sql, ...params) => prep(sql).get(...params),
    all: (sql, ...params) => prep(sql).all(...params),
    run: (sql, ...params) => prep(sql).run(...params),
    close: () => db.close(),
  };
}

module.exports = { openDb };
