'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { ensurePartyIdColumn } = require('./party-binding'); const { ensureKeyExpiryAudit } = require('./key-expiry-audit');

/**
 * Initialize SQLite database for Engine and Resolver state.
 * @param {string} dbPath
 * @returns {DatabaseSync}
 */
function openDatabase(dbPath) {
  if (dbPath !== ':memory:') {
    const dir = path.dirname(dbPath);
    fs.mkdirSync(dir, { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  if (dbPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS engine_rules (
      rule_version TEXT PRIMARY KEY,
      rule_id TEXT NOT NULL,
      vertical TEXT NOT NULL,
      rule_version_tag TEXT NOT NULL,
      proximity_threshold_meters INTEGER NOT NULL,
      zone_a_min_meters INTEGER NOT NULL,
      presence_timer_seconds INTEGER NOT NULL,
      arrival_window_seconds INTEGER NOT NULL,
      vertical_params_json TEXT,
      canonicalization TEXT NOT NULL DEFAULT 'RFC8785-JCS',
      schema_version TEXT NOT NULL DEFAULT '1.0.0',
      created_at TEXT NOT NULL,
      UNIQUE (vertical, rule_version_tag)
    );

    CREATE INDEX IF NOT EXISTS idx_engine_rules_vertical
      ON engine_rules (vertical, created_at);

    CREATE TABLE IF NOT EXISTS commitments (
      commitment_id TEXT PRIMARY KEY,
      schema_version TEXT NOT NULL DEFAULT '1.0.0',
      party_a_id TEXT NOT NULL,
      party_b_id TEXT NOT NULL,
      party_a_pub_key TEXT NOT NULL,
      party_b_pub_key TEXT NOT NULL,
      vertical TEXT NOT NULL,
      rule_id TEXT NOT NULL,
      rule_version_tag TEXT NOT NULL,
      rule_version TEXT NOT NULL,
      rule_snapshot_json TEXT NOT NULL,
      state TEXT NOT NULL,
      vertical_outcome TEXT,
      meeting_point_hint_json TEXT,
      first_arrival_party_id TEXT,
      anchor_pin_json TEXT,
      ephemeral_qr_nonce TEXT,
      scheduled_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      anchor_dropped_at TEXT,
      presence_deadline_at TEXT,
      proximity_verified_at TEXT,
      resolved_at TEXT,
      metadata_json TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_commitments_party_a
      ON commitments (party_a_id, created_at);

    CREATE INDEX IF NOT EXISTS idx_commitments_party_b
      ON commitments (party_b_id, created_at);

    CREATE INDEX IF NOT EXISTS idx_commitments_state_vertical
      ON commitments (vertical, state);

    CREATE INDEX IF NOT EXISTS idx_commitments_updated_at
      ON commitments (updated_at);

    CREATE TABLE IF NOT EXISTS api_keys (
      key_id TEXT PRIMARY KEY,
      role TEXT NOT NULL,
      scopes_json TEXT NOT NULL,
      key_salt TEXT NOT NULL,
      key_hash TEXT NOT NULL UNIQUE,
      label TEXT,
      party_id TEXT, expires_at TEXT, -- nullable binding/expiry; NULL = legacy
      created_at TEXT NOT NULL,
      revoked_at TEXT,
      revocation_reason TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_api_keys_role
      ON api_keys (role, revoked_at);
  `);
  ensurePartyIdColumn(db); ensureKeyExpiryAudit(db); // pre-binding/expiry DBs: add columns in place

  return db;
}

module.exports = {
  openDatabase,
};
