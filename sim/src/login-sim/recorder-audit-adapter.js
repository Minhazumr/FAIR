'use strict';

/**
 * ============================================================================
 * SIMULATED RECORDER AUDIT ADAPTER — ISOLATED SIMULATION-ONLY
 * ============================================================================
 * Logs simulated Login with FAIR grant, sampled token issuance, revocation,
 * and §3A recovery audit events into an ISOLATED ephemeral in-memory SQLite
 * audit log with append-only triggers, SHA-256 hash chaining, and hybrid
 * Ed25519 + ML-DSA-65 signatures via recorder/src/crypto-wrapper.js.
 *
 * Isolation guarantee:
 *   - NEVER writes to the production Recorder SQLite database.
 *   - NEVER alters docs/schemas/recorder-event.schema.json or its production
 *     10-state commitment FSM event_type enum (pending schema sign-off).
 * ============================================================================
 */

const { DatabaseSync } = require('node:sqlite');
const cryptoWrapper = require('../../../recorder/src/crypto-wrapper');
const {
  GENESIS_PREV_HASH,
  canonicalizeJson,
  sha256Prefixed,
} = require('../../../recorder/src/canonical');
const {
  HYBRID_ALG_ID,
  H02_SIMULATION_BANNER,
  signHybridPayload,
  verifyHybridPayload,
} = require('./h02-mock-identity-root');
const { randomId } = require('./mandate-store');

const AUDIT_EVENT_DOMAIN_TAG = 'FAIR-SIM-LOGIN-AUDIT-V1:';

const SIM_LOGIN_AUDIT_EVENT_TYPES = Object.freeze([
  'SIM_LOGIN_MANDATE_GRANTED',
  'SIM_LOGIN_TOKEN_ISSUED',
  'SIM_LOGIN_MANDATE_REVOKED',
  'SIM_LOGIN_RECOVERY_INITIATED',
  'SIM_LOGIN_RECOVERY_CANCELLED',
]);

class RecorderAuditAdapter {
  /**
   * @param {{
   *   cryptoWrapper?: object,
   *   dbPath?: string,
   *   keySeed?: string|Buffer,
   *   tokenSampleEvery?: number,
   *   now?: () => number,
   * }} [options]
   */
  constructor(options = {}) {
    const dbPath = options.dbPath ?? ':memory:';
    if (dbPath !== ':memory:') {
      throw new Error('Simulation RecorderAuditAdapter must use :memory: to remain isolated from production DBs');
    }
    this.dbPath = dbPath;
    this.wrapper = options.cryptoWrapper || cryptoWrapper;
    this.now = typeof options.now === 'function' ? options.now : () => Date.now();
    this.tokenSampleEvery = Number.isInteger(options.tokenSampleEvery) && options.tokenSampleEvery >= 1
      ? options.tokenSampleEvery
      : 1;

    this.auditKeyPair = options.keySeed
      ? this.wrapper.keyPairFromSeed(HYBRID_ALG_ID, options.keySeed)
      : this.wrapper.generateKeyPair(HYBRID_ALG_ID);
    this.auditPublicKey = this.wrapper.exportPublicKey(HYBRID_ALG_ID, this.auditKeyPair);

    this.tokenIssuanceAttempts = 0;
    this.tokenIssuancesLogged = 0;

    this.db = new DatabaseSync(':memory:');
    this._initSchema();
  }

  _initSchema() {
    this.db.exec(`
      CREATE TABLE sim_login_audit_events (
        seq INTEGER PRIMARY KEY,
        event_id TEXT NOT NULL UNIQUE,
        event_type TEXT NOT NULL,
        mandate_id TEXT,
        actor_id TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        occurred_at TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL,
        alg_id TEXT NOT NULL,
        signature_json TEXT NOT NULL
      );

      CREATE TRIGGER block_audit_update
      BEFORE UPDATE ON sim_login_audit_events
      BEGIN
        SELECT RAISE(ABORT, 'sim_login_audit_events is append-only');
      END;

      CREATE TRIGGER block_audit_delete
      BEFORE DELETE ON sim_login_audit_events
      BEGIN
        SELECT RAISE(ABORT, 'sim_login_audit_events is append-only');
      END;
    `);
  }

  close() {
    this.db.close();
  }

  _appendAuditEvent({ eventType, mandateId = null, actorId, payload }) {
    if (!SIM_LOGIN_AUDIT_EVENT_TYPES.includes(eventType)) {
      throw new Error(`Unsupported simulation audit event_type: ${String(eventType)}`);
    }
    const last = this.db
      .prepare('SELECT seq, event_hash FROM sim_login_audit_events ORDER BY seq DESC LIMIT 1')
      .get();

    const seq = last ? last.seq + 1 : 1;
    const prevHash = last ? last.event_hash : GENESIS_PREV_HASH;
    const eventId = randomId('aud');
    const occurredAt = new Date(this.now()).toISOString();

    const hashable = {
      seq,
      event_id: eventId,
      event_type: eventType,
      mandate_id: mandateId,
      actor_id: actorId,
      payload,
      occurred_at: occurredAt,
      prev_hash: prevHash,
      simulation_only: true,
    };
    const eventHash = sha256Prefixed(canonicalizeJson(hashable));
    const signature = signHybridPayload(
      this.wrapper,
      this.auditKeyPair,
      AUDIT_EVENT_DOMAIN_TAG,
      { event_hash: eventHash, seq, event_type: eventType }
    );

    this.db
      .prepare(
        `INSERT INTO sim_login_audit_events (
          seq, event_id, event_type, mandate_id, actor_id,
          payload_json, occurred_at, prev_hash, event_hash, alg_id, signature_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        seq,
        eventId,
        eventType,
        mandateId,
        actorId,
        JSON.stringify(payload),
        occurredAt,
        prevHash,
        eventHash,
        HYBRID_ALG_ID,
        JSON.stringify(signature)
      );

    return {
      ...H02_SIMULATION_BANNER,
      seq,
      event_id: eventId,
      event_type: eventType,
      mandate_id: mandateId,
      actor_id: actorId,
      payload,
      occurred_at: occurredAt,
      prev_hash: prevHash,
      event_hash: eventHash,
      alg_id: HYBRID_ALG_ID,
      signature,
    };
  }

  logGrant(mandate) {
    return this._appendAuditEvent({
      eventType: 'SIM_LOGIN_MANDATE_GRANTED',
      mandateId: mandate.mandate_id,
      actorId: mandate.user_id,
      payload: {
        device_id: mandate.device_id,
        agent_id: mandate.agent_id,
        agent_key_fingerprint: mandate.agent_key_fingerprint,
        scopes: mandate.scopes,
        vertical_limits: mandate.vertical_limits,
        value_caps: mandate.value_caps,
        expires_at: mandate.expires_at,
        grant_alg_id: mandate.alg_id,
      },
    });
  }

  /**
   * Sampled token issuance audit logging (per design.md §1.4: "Grants, uses (sampled), and revocations").
   */
  logTokenIssued(tokenResponse) {
    this.tokenIssuanceAttempts += 1;
    if ((this.tokenIssuanceAttempts - 1) % this.tokenSampleEvery !== 0) {
      return { sampled: false, attempt: this.tokenIssuanceAttempts };
    }
    this.tokenIssuancesLogged += 1;
    const event = this._appendAuditEvent({
      eventType: 'SIM_LOGIN_TOKEN_ISSUED',
      mandateId: tokenResponse.mandate_id,
      actorId: tokenResponse.claims.sub,
      payload: {
        token_id: tokenResponse.token_id,
        scopes: tokenResponse.scopes,
        expires_at: tokenResponse.expires_at,
        alg_id: tokenResponse.alg_id,
        sample_every: this.tokenSampleEvery,
        attempt_index: this.tokenIssuanceAttempts,
      },
    });
    return { sampled: true, attempt: this.tokenIssuanceAttempts, event };
  }

  logRevocation(revocationResult) {
    return this._appendAuditEvent({
      eventType: 'SIM_LOGIN_MANDATE_REVOKED',
      mandateId: revocationResult.mandate_id,
      actorId: revocationResult.revoked_by,
      payload: {
        revoked_at: revocationResult.revoked_at,
        grace_window_seconds: revocationResult.grace_window_seconds,
      },
    });
  }

  logRecoveryEvent(eventType, details) {
    return this._appendAuditEvent({
      eventType,
      mandateId: null,
      actorId: details.user_id,
      payload: details,
    });
  }

  listAuditEvents({ eventType = null, mandateId = null } = {}) {
    const clauses = [];
    const params = [];
    if (eventType) {
      clauses.push('event_type = ?');
      params.push(eventType);
    }
    if (mandateId) {
      clauses.push('mandate_id = ?');
      params.push(mandateId);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(`SELECT * FROM sim_login_audit_events ${where} ORDER BY seq ASC`)
      .all(...params);

    return rows.map((row) => ({
      seq: row.seq,
      event_id: row.event_id,
      event_type: row.event_type,
      mandate_id: row.mandate_id,
      actor_id: row.actor_id,
      payload: JSON.parse(row.payload_json),
      occurred_at: row.occurred_at,
      prev_hash: row.prev_hash,
      event_hash: row.event_hash,
      alg_id: row.alg_id,
      signature: JSON.parse(row.signature_json),
    }));
  }

  verifyAuditChain() {
    const events = this.listAuditEvents();
    const errors = [];
    let expectedPrev = GENESIS_PREV_HASH;
    let expectedSeq = 1;

    for (const evt of events) {
      if (evt.seq !== expectedSeq) {
        errors.push(`Expected seq ${expectedSeq}, got ${evt.seq}`);
      }
      if (evt.prev_hash !== expectedPrev) {
        errors.push(`Broken prev_hash at seq ${evt.seq}`);
      }
      const recomputed = sha256Prefixed(canonicalizeJson({
        seq: evt.seq,
        event_id: evt.event_id,
        event_type: evt.event_type,
        mandate_id: evt.mandate_id,
        actor_id: evt.actor_id,
        payload: evt.payload,
        occurred_at: evt.occurred_at,
        prev_hash: evt.prev_hash,
        simulation_only: true,
      }));
      if (recomputed !== evt.event_hash) {
        errors.push(`Hash mismatch at seq ${evt.seq}`);
      }
      const sigCheck = verifyHybridPayload(
        this.wrapper,
        this.auditPublicKey,
        AUDIT_EVENT_DOMAIN_TAG,
        { event_hash: evt.event_hash, seq: evt.seq, event_type: evt.event_type },
        evt.signature
      );
      if (!sigCheck.valid) {
        errors.push(`Hybrid signature failed at seq ${evt.seq}: ${sigCheck.errors.join('; ')}`);
      }
      expectedPrev = evt.event_hash;
      expectedSeq += 1;
    }

    return {
      valid: errors.length === 0,
      event_count: events.length,
      errors,
    };
  }

  getStats() {
    const row = this.db.prepare('SELECT COUNT(*) AS cnt FROM sim_login_audit_events').get();
    return {
      isolated_db_path: this.dbPath,
      total_logged: row.cnt,
      token_issuance_attempts: this.tokenIssuanceAttempts,
      token_issuances_logged: this.tokenIssuancesLogged,
      token_sample_every: this.tokenSampleEvery,
      production_schema_untouched: true,
    };
  }
}

module.exports = {
  AUDIT_EVENT_DOMAIN_TAG,
  SIM_LOGIN_AUDIT_EVENT_TYPES,
  RecorderAuditAdapter,
};
