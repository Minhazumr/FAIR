'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  schema_version TEXT NOT NULL DEFAULT '1.0.0',
  event_id TEXT NOT NULL UNIQUE,
  commitment_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  party_a_id TEXT NOT NULL,
  party_b_id TEXT NOT NULL,
  party_a_pub_key TEXT NOT NULL,
  party_b_pub_key TEXT NOT NULL,
  rule_version TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  occurred_at TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_commitment_seq
  ON events (commitment_id, seq);

CREATE TRIGGER IF NOT EXISTS prevent_events_update
BEFORE UPDATE ON events
BEGIN
  SELECT RAISE(ABORT, 'FAIR Recorder: events table is append-only; UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS prevent_events_delete
BEFORE DELETE ON events
BEGIN
  SELECT RAISE(ABORT, 'FAIR Recorder: events table is append-only; DELETE is forbidden');
END;

CREATE TABLE IF NOT EXISTS receipts (
  event_id TEXT PRIMARY KEY REFERENCES events(event_id),
  schema_version TEXT NOT NULL DEFAULT '1.0.0',
  seq INTEGER NOT NULL UNIQUE,
  commitment_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  recorder_pub_key TEXT NOT NULL,
  party_a_receipt_id TEXT NOT NULL UNIQUE,
  party_a_id TEXT NOT NULL,
  party_a_alg_id TEXT NOT NULL DEFAULT 'ed25519',
  party_a_payload_hash TEXT NOT NULL,
  party_a_signature TEXT NOT NULL,
  party_b_receipt_id TEXT NOT NULL UNIQUE,
  party_b_id TEXT NOT NULL,
  party_b_alg_id TEXT NOT NULL DEFAULT 'ed25519',
  party_b_payload_hash TEXT NOT NULL,
  party_b_signature TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS prevent_receipts_update
BEFORE UPDATE ON receipts
BEGIN
  SELECT RAISE(ABORT, 'FAIR Recorder: receipts table is append-only; UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS prevent_receipts_delete
BEFORE DELETE ON receipts
BEGIN
  SELECT RAISE(ABORT, 'FAIR Recorder: receipts table is append-only; DELETE is forbidden');
END;

CREATE TABLE IF NOT EXISTS batches (
  batch_id TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  event_count INTEGER NOT NULL,
  start_seq INTEGER,
  end_seq INTEGER,
  merkle_root TEXT,
  ots_mode TEXT,
  ots_status TEXT,
  ots_calendar_url TEXT,
  ots_proof_base64 TEXT,
  bitcoin_block_height INTEGER,
  ots_anchored_at TEXT,
  ots_file_path TEXT,
  root_alg_id TEXT,
  root_ed25519_sig TEXT,
  root_mldsa_sig TEXT,
  recorder_mldsa_pub_key_b64 TEXT,
  reanchor_parent_batch_id TEXT,
  created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS prevent_batches_update
BEFORE UPDATE ON batches
BEGIN
  SELECT RAISE(ABORT, 'FAIR Recorder: batches table is append-only; UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS prevent_batches_delete
BEFORE DELETE ON batches
BEGIN
  SELECT RAISE(ABORT, 'FAIR Recorder: batches table is append-only; DELETE is forbidden');
END;

CREATE TABLE IF NOT EXISTS batch_attestation_upgrades (
  upgrade_id INTEGER PRIMARY KEY AUTOINCREMENT,
  batch_id TEXT NOT NULL REFERENCES batches(batch_id),
  ots_status TEXT NOT NULL,
  ots_proof_base64 TEXT NOT NULL,
  bitcoin_block_height INTEGER NOT NULL,
  ots_anchored_at TEXT NOT NULL,
  ots_file_path TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_batch_attestation_upgrades_batch_id
  ON batch_attestation_upgrades (batch_id, upgrade_id DESC);

CREATE TRIGGER IF NOT EXISTS prevent_batch_upgrades_update
BEFORE UPDATE ON batch_attestation_upgrades
BEGIN
  SELECT RAISE(ABORT, 'FAIR Recorder: batch_attestation_upgrades table is append-only; UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS prevent_batch_upgrades_delete
BEFORE DELETE ON batch_attestation_upgrades
BEGIN
  SELECT RAISE(ABORT, 'FAIR Recorder: batch_attestation_upgrades table is append-only; DELETE is forbidden');
END;

CREATE TABLE IF NOT EXISTS batch_events (
  event_id TEXT PRIMARY KEY REFERENCES events(event_id),
  seq INTEGER NOT NULL UNIQUE,
  batch_id TEXT NOT NULL REFERENCES batches(batch_id),
  merkle_root TEXT NOT NULL,
  leaf_hash TEXT NOT NULL,
  leaf_index INTEGER NOT NULL,
  tree_size INTEGER NOT NULL,
  siblings_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_batch_events_batch_id
  ON batch_events (batch_id, leaf_index);

CREATE TRIGGER IF NOT EXISTS prevent_batch_events_update
BEFORE UPDATE ON batch_events
BEGIN
  SELECT RAISE(ABORT, 'FAIR Recorder: batch_events table is immutable; UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS prevent_batch_events_delete
BEFORE DELETE ON batch_events
BEGIN
  SELECT RAISE(ABORT, 'FAIR Recorder: batch_events table is immutable; DELETE is forbidden');
END;
`;

function migrateReceiptsTable(db) {
  const columns = new Set(db.prepare('PRAGMA table_info(receipts)').all().map((col) => col.name));
  if (!columns.has('party_a_alg_id')) {
    db.exec("ALTER TABLE receipts ADD COLUMN party_a_alg_id TEXT NOT NULL DEFAULT 'ed25519';");
  }
  if (!columns.has('party_b_alg_id')) {
    db.exec("ALTER TABLE receipts ADD COLUMN party_b_alg_id TEXT NOT NULL DEFAULT 'ed25519';");
  }
}

function migrateBatchesTable(db) {
  const columns = new Set(db.prepare('PRAGMA table_info(batches)').all().map((col) => col.name));
  const batchColumns = [
    'root_alg_id',
    'root_ed25519_sig',
    'root_mldsa_sig',
    'recorder_mldsa_pub_key_b64',
    'reanchor_parent_batch_id',
  ];
  for (const colName of batchColumns) {
    if (!columns.has(colName)) {
      db.exec(`ALTER TABLE batches ADD COLUMN ${colName} TEXT;`);
    }
  }
}

function openRecorderDatabase(dbPath = ':memory:') {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec(SCHEMA_SQL);
  migrateReceiptsTable(db);
  migrateBatchesTable(db);
  return db;
}

function withTransaction(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch (_) {
      // ignore if already rolled back
    }
    throw err;
  }
}

function rowToEvent(row) {
  if (!row) return null;
  return {
    schema_version: row.schema_version,
    event_id: row.event_id,
    seq: row.seq,
    commitment_id: row.commitment_id,
    event_type: row.event_type,
    actor_id: row.actor_id,
    party_a_id: row.party_a_id,
    party_b_id: row.party_b_id,
    rule_version: row.rule_version,
    payload: JSON.parse(row.payload_json),
    occurred_at: row.occurred_at,
    prev_hash: row.prev_hash,
    event_hash: row.event_hash,
  };
}

function buildOtsAnchor(batchRow, upgradeRow = null) {
  if (!batchRow || !batchRow.ots_mode) return null;
  return {
    batch_id: batchRow.batch_id,
    merkle_root: batchRow.merkle_root,
    mode: batchRow.ots_mode,
    status: upgradeRow ? upgradeRow.ots_status : batchRow.ots_status,
    calendar_url: batchRow.ots_calendar_url,
    ots_proof_base64: upgradeRow ? upgradeRow.ots_proof_base64 : batchRow.ots_proof_base64,
    bitcoin_block_height: upgradeRow ? upgradeRow.bitcoin_block_height : batchRow.bitcoin_block_height,
    anchored_at: upgradeRow ? upgradeRow.ots_anchored_at : batchRow.ots_anchored_at,
  };
}

function buildBatchRootSignature(row) {
  if (!row || !row.root_alg_id || !row.root_ed25519_sig || !row.root_mldsa_sig) {
    return null;
  }
  return {
    alg_id: row.root_alg_id,
    crypto_version: '1.0.0',
    ed25519_sig: row.root_ed25519_sig,
    mldsa_sig: row.root_mldsa_sig,
    recorder_mldsa_pub_key_b64: row.recorder_mldsa_pub_key_b64 || null,
  };
}

function rowToBatchSummary(row, upgradeRow = null) {
  if (!row) return null;
  const summary = {
    batch_id: row.batch_id,
    status: row.status,
    event_count: row.event_count,
    start_seq: row.start_seq,
    end_seq: row.end_seq,
    merkle_root: row.merkle_root,
    ots_anchor: buildOtsAnchor(row, upgradeRow),
    root_signature: buildBatchRootSignature(row),
    created_at: row.created_at,
  };
  if (row.reanchor_parent_batch_id) {
    summary.reanchor_parent_batch_id = row.reanchor_parent_batch_id;
  }
  return summary;
}

function rowToReceiptBundle(receiptRow, batchEventRow, batchRow, upgradeRow = null) {
  if (!receiptRow) return null;
  const merkleProof = batchEventRow
    ? {
        batch_id: batchEventRow.batch_id,
        merkle_root: batchEventRow.merkle_root,
        leaf_hash: batchEventRow.leaf_hash,
        leaf_index: batchEventRow.leaf_index,
        tree_size: batchEventRow.tree_size,
        siblings: JSON.parse(batchEventRow.siblings_json),
      }
    : null;

  const otsAnchor = buildOtsAnchor(batchRow, upgradeRow);

  return {
    schema_version: receiptRow.schema_version,
    event_id: receiptRow.event_id,
    seq: receiptRow.seq,
    commitment_id: receiptRow.commitment_id,
    event_type: receiptRow.event_type,
    event_hash: receiptRow.event_hash,
    issued_at: receiptRow.issued_at,
    recorder_pub_key: receiptRow.recorder_pub_key,
    party_a_receipt: {
      receipt_id: receiptRow.party_a_receipt_id,
      party_id: receiptRow.party_a_id,
      role: 'party_a',
      alg_id: receiptRow.party_a_alg_id || 'ed25519',
      payload_hash: receiptRow.party_a_payload_hash,
      signature: receiptRow.party_a_signature,
    },
    party_b_receipt: {
      receipt_id: receiptRow.party_b_receipt_id,
      party_id: receiptRow.party_b_id,
      role: 'party_b',
      alg_id: receiptRow.party_b_alg_id || 'ed25519',
      payload_hash: receiptRow.party_b_payload_hash,
      signature: receiptRow.party_b_signature,
    },
    merkle_proof: merkleProof,
    ots_anchor: otsAnchor,
  };
}

module.exports = {
  openRecorderDatabase,
  withTransaction,
  rowToEvent,
  rowToBatchSummary,
  rowToReceiptBundle,
};
