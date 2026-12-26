'use strict';

// FAIR key expiry + audit events, first slice (Chats row1335 refill,
// promotion step 3 from the (d) parity packet). An api_keys row may
// carry a nullable expires_at: NULL = no expiry (legacy behaviour,
// unchanged). Expiry is enforced in authenticate() only after the
// constant-time HMAC digest match, so an expired-key response never
// leaks key existence to a wrong-secret caller (Gemini row1336).
// Key create/revoke and sensitive-scope authorizations append rows to
// auth_audit_events carrying the actor key_id; create/revoke audit
// writes run in the same transaction as the key write, so an audit
// failure rolls the key change back instead of failing open.

const { BadRequestError } = require('./errors');

// Scopes whose grant is audit-worthy even before the route body runs.
// The event records the authorization grant (actor + scope), not the
// downstream operation outcome; key create/revoke get their own
// committed events below.
const SENSITIVE_SCOPES = Object.freeze(new Set([
  'engine:write', 'auth:keys:write',
  'recorder:events:write', 'recorder:batches:write',
]));

function validateExpiresAt(expiresAt) {
  if (expiresAt === undefined || expiresAt === null) return null;
  if (typeof expiresAt !== 'string') {
    throw new BadRequestError('INVALID_FIELD', 'expires_at must be an ISO 8601 timestamp or null');
  }
  const ms = Date.parse(expiresAt);
  if (!Number.isFinite(ms)) {
    throw new BadRequestError('INVALID_FIELD', 'expires_at must be an ISO 8601 timestamp or null');
  }
  // Normalized to canonical UTC ISO. A past value is accepted and
  // means the key is already expired; rejecting it would only force
  // callers to fake a future date for a dead-on-arrival key.
  return new Date(ms).toISOString();
}

function isExpired(row, nowIso) {
  if (!row || !row.expires_at) return false;
  const expMs = Date.parse(row.expires_at);
  const nowMs = Date.parse(nowIso);
  // Unparseable stored value fails closed: treat as expired.
  if (!Number.isFinite(expMs) || !Number.isFinite(nowMs)) return true;
  return expMs <= nowMs;
}

// Existing databases predate both additions; add them in place. New
// tables get expires_at from the DDL in auth.js/db.js. Idempotent.
function ensureKeyExpiryAudit(db) {
  const cols = db.prepare('PRAGMA table_info(api_keys)').all();
  if (cols.length > 0 && !cols.some((c) => c.name === 'expires_at')) {
    db.exec('ALTER TABLE api_keys ADD COLUMN expires_at TEXT');
  }
  db.exec(`
    CREATE TABLE IF NOT EXISTS auth_audit_events (
      audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
      event_type TEXT NOT NULL,
      actor_key_id TEXT,
      subject_key_id TEXT,
      detail_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_auth_audit_subject
      ON auth_audit_events (subject_key_id, audit_id);
  `);
}

function recordAuditEvent(db, { event_type, actor_key_id = null, subject_key_id = null, detail = {}, created_at }) {
  db.prepare(`
    INSERT INTO auth_audit_events (event_type, actor_key_id, subject_key_id, detail_json, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(event_type, actor_key_id ?? null, subject_key_id ?? null, JSON.stringify(detail ?? {}), created_at);
}

function listAuditEvents(db, limit = 100) {
  const capped = Math.max(1, Math.min(1000, Math.trunc(limit) || 100));
  return db.prepare(
    'SELECT * FROM auth_audit_events ORDER BY audit_id DESC LIMIT ?'
  ).all(capped).reverse().map((row) => ({
    audit_id: row.audit_id,
    event_type: row.event_type,
    actor_key_id: row.actor_key_id ?? null,
    subject_key_id: row.subject_key_id ?? null,
    detail: JSON.parse(row.detail_json),
    created_at: row.created_at,
  }));
}

// Run fn() and its audit insert atomically: any throw (including an
// audit-table failure) rolls both back. Never fail-open.
function withAuditTransaction(db, fn) {
  db.exec('BEGIN');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch { /* already rolled back */ }
    throw err;
  }
}

module.exports = {
  SENSITIVE_SCOPES,
  validateExpiresAt,
  isExpired,
  ensureKeyExpiryAudit,
  recordAuditEvent,
  listAuditEvents,
  withAuditTransaction,
};
