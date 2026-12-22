'use strict';

/**
 * ============================================================================
 * SIMULATED MANDATE STORE & §3A PASSWORD FALLBACK — NON-PRODUCTION
 * ============================================================================
 * Ephemeral in-memory SQLite (node:sqlite) store for Login with FAIR mandates
 * and §3A password + SIM OTP recovery state.
 *
 * H-02 Status: UNRESOLVED — depends on h02-mock-identity-root.js (simulation-only).
 * ============================================================================
 */

const nodeCrypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { canonicalizeJson } = require('../../../recorder/src/canonical');
const {
  HYBRID_ALG_ID,
  H02_SIMULATION_BANNER,
  verifyHybridPayload,
} = require('./h02-mock-identity-root');

const GRANT_DOMAIN_TAG = 'FAIR-LOGIN-GRANT-V1:';
const REVOKE_DOMAIN_TAG = 'FAIR-LOGIN-REVOKE-V1:';
const RECOVERY_CANCEL_DOMAIN_TAG = 'FAIR-LOGIN-RECOVERY-CANCEL-V1:';

const SUPPORTED_SCOPES = Object.freeze([
  'score:read',
  'commitment:create',
  'commitment:read',
  'checkin:write',
]);

const SUPPORTED_VERTICALS = Object.freeze([
  'textbook_exchange',
  'equipment_loan',
  'tutor_booking',
]);

const ALLOWED_SCORE_DIMENSIONS = Object.freeze([
  'activity_tier',
  'completion_ratio',
  'punctuality_band',
  'trust_band',
]);

const SIMULATED_BREACH_CORPUS = new Set([
  'password',
  'password123',
  '123456',
  '12345678',
  '1234567890',
  'qwerty1234',
  'letmein123',
  'fair123456',
  'admin12345',
  'welcome123',
]);

class LoginSimError extends Error {
  constructor(statusCode, code, message, details = null) {
    super(message);
    this.name = 'LoginSimError';
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

/**
 * Argon2id KDF provider backed by Node.js stdlib `crypto.argon2Sync` (Node v24.22.1+).
 */
function createArgon2idKdfProvider(params = {}) {
  if (typeof nodeCrypto.argon2Sync !== 'function') {
    throw new Error('node:crypto.argon2Sync is not available in this Node build');
  }
  const parallelism = params.parallelism ?? 1;
  const memory = params.memory ?? 8192; // KiB (8 MiB for fast sim tests; production can raise)
  const passes = params.passes ?? 2;
  const tagLength = params.tagLength ?? 32;

  return Object.freeze({
    algorithm: 'argon2id',
    argon2id_swap_in_target: 'argon2id',
    hashPassword(password) {
      const salt = nodeCrypto.randomBytes(16);
      const digest = nodeCrypto.argon2Sync('argon2id', {
        message: Buffer.from(password, 'utf8'),
        nonce: salt,
        parallelism,
        memory,
        passes,
        tagLength,
      });
      return `argon2id$m=${memory},t=${passes},p=${parallelism}$${salt.toString('base64')}$${digest.toString('base64')}`;
    },
    verifyPassword(password, encodedHash) {
      if (typeof encodedHash !== 'string' || !encodedHash.startsWith('argon2id$')) {
        return false;
      }
      const parts = encodedHash.split('$');
      if (parts.length !== 4) return false;
      const meta = Object.fromEntries(parts[1].split(',').map((kv) => kv.split('=')));
      const salt = Buffer.from(parts[2], 'base64');
      const expected = Buffer.from(parts[3], 'base64');
      const derived = nodeCrypto.argon2Sync('argon2id', {
        message: Buffer.from(password, 'utf8'),
        nonce: salt,
        parallelism: Number(meta.p),
        memory: Number(meta.m),
        passes: Number(meta.t),
        tagLength: expected.length,
      });
      return derived.length === expected.length && nodeCrypto.timingSafeEqual(derived, expected);
    },
  });
}

/**
 * Fallback scrypt KDF provider using `node:crypto.scryptSync`, explicitly labeled
 * for argon2id swap-in on runtimes lacking native `crypto.argon2`.
 */
function createScryptFallbackKdfProvider(params = {}) {
  const N = params.N ?? 16384;
  const r = params.r ?? 8;
  const p = params.p ?? 1;
  const keyLen = params.keyLen ?? 32;

  return Object.freeze({
    algorithm: 'scrypt-fallback-for-argon2id-swap-in',
    argon2id_swap_in_target: 'argon2id',
    hashPassword(password) {
      const salt = nodeCrypto.randomBytes(16);
      const derived = nodeCrypto.scryptSync(Buffer.from(password, 'utf8'), salt, keyLen, { N, r, p });
      return `scrypt-argon2id-swap$N=${N},r=${r},p=${p}$${salt.toString('base64')}$${derived.toString('base64')}`;
    },
    verifyPassword(password, encodedHash) {
      if (typeof encodedHash !== 'string' || !encodedHash.startsWith('scrypt-argon2id-swap$')) {
        return false;
      }
      const parts = encodedHash.split('$');
      if (parts.length !== 4) return false;
      const meta = Object.fromEntries(parts[1].split(',').map((kv) => kv.split('=')));
      const salt = Buffer.from(parts[2], 'base64');
      const expected = Buffer.from(parts[3], 'base64');
      const derived = nodeCrypto.scryptSync(Buffer.from(password, 'utf8'), salt, expected.length, {
        N: Number(meta.N),
        r: Number(meta.r),
        p: Number(meta.p),
      });
      return derived.length === expected.length && nodeCrypto.timingSafeEqual(derived, expected);
    },
  });
}

/**
 * Select native `crypto.argon2Sync` when available, otherwise `scryptSync` fallback.
 */
function createDefaultKdfProvider(options = {}) {
  if (options.preferred !== 'scrypt' && typeof nodeCrypto.argon2Sync === 'function') {
    return createArgon2idKdfProvider(options);
  }
  return createScryptFallbackKdfProvider(options);
}

function buildGrantSignPayload({
  user_id,
  device_id,
  agent_id,
  agent_key_fingerprint,
  app_id,
  scopes,
  vertical_limits,
  value_caps,
  requested_dimensions,
  issued_at,
  expires_at,
}) {
  return {
    user_id,
    device_id,
    agent_id,
    agent_key_fingerprint,
    app_id: app_id ?? null,
    scopes: [...scopes].sort(),
    vertical_limits: [...vertical_limits].sort(),
    value_caps,
    requested_dimensions: [...requested_dimensions].sort(),
    issued_at,
    expires_at,
  };
}

function randomId(prefix) {
  return `${prefix}_${nodeCrypto.randomBytes(8).toString('hex')}`;
}

function randomOtpCode() {
  return String(nodeCrypto.randomInt(100000, 1000000));
}

class MandateStore {
  /**
   * @param {{
   *   identityRoot: import('./h02-mock-identity-root').MockH02IdentityRoot,
   *   kdfProvider?: object,
   *   now?: () => number,
   *   platformSafetyActorIds?: string[],
   * }} options
   */
  constructor(options = {}) {
    if (!options.identityRoot) {
      throw new TypeError('MandateStore requires an identityRoot instance');
    }
    this.identityRoot = options.identityRoot;
    this.kdfProvider = options.kdfProvider || createDefaultKdfProvider();
    this.now = typeof options.now === 'function' ? options.now : () => Date.now();
    this.platformSafetyActorIds = new Set(options.platformSafetyActorIds || ['system:platform-safety']);
    this.db = new DatabaseSync(':memory:');
    this._initSchema();
  }

  _initSchema() {
    this.db.exec(`
      CREATE TABLE mandates (
        mandate_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        granting_device_pub_key_json TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        agent_key_fingerprint TEXT NOT NULL,
        agent_pub_key_json TEXT NOT NULL,
        app_id TEXT,
        scopes_json TEXT NOT NULL,
        vertical_limits_json TEXT NOT NULL,
        value_caps_json TEXT NOT NULL,
        requested_dimensions_json TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        issued_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        alg_id TEXT NOT NULL,
        granting_device_signature_json TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        revoked_at TEXT,
        revoked_by TEXT,
        revocation_reason TEXT,
        created_via_recovery_id TEXT
      );

      CREATE TABLE password_credentials (
        user_id TEXT PRIMARY KEY,
        kdf_algorithm TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE sim_otps (
        otp_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        phone TEXT NOT NULL,
        otp_code TEXT NOT NULL,
        issued_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE grant_requests (
        grant_request_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        requested_at_ms INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING'
      );

      CREATE TABLE recovery_enrollments (
        recovery_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        new_device_id TEXT NOT NULL,
        fallback_started_at_ms INTEGER NOT NULL,
        cooling_off_until_ms INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'COOLING_OFF',
        cancelled_by_device_id TEXT
      );
    `);
  }

  close() {
    this.db.close();
  }

  setKdfProvider(provider) {
    if (!provider || typeof provider.hashPassword !== 'function' || typeof provider.verifyPassword !== 'function') {
      throw new TypeError('KDF provider must implement hashPassword and verifyPassword');
    }
    this.kdfProvider = provider;
  }

  /**
   * Record a pre-existing grant request timestamp (used to test §3A rule that
   * fallback-enrolled keys cannot approve grants requested before fallback began).
   */
  createGrantRequest({ grantRequestId = null, userId, agentId, requestedAtMs = null } = {}) {
    const id = grantRequestId || randomId('greq');
    const ts = typeof requestedAtMs === 'number' ? requestedAtMs : this.now();
    this.db
      .prepare(
        `INSERT INTO grant_requests (grant_request_id, user_id, agent_id, requested_at_ms, status)
         VALUES (?, ?, ?, ?, 'PENDING')`
      )
      .run(id, userId, agentId, ts);
    return { grant_request_id: id, user_id: userId, agent_id: agentId, requested_at_ms: ts, status: 'PENDING' };
  }

  _validateGrantInputs({ scopes, verticalLimits, valueCaps, requestedDimensions, issuedAtMs, expiresAtMs }) {
    if (!Array.isArray(scopes) || scopes.length === 0) {
      throw new LoginSimError(422, 'INVALID_SCOPES', 'scopes must be a non-empty array');
    }
    for (const s of scopes) {
      if (!SUPPORTED_SCOPES.includes(s)) {
        throw new LoginSimError(422, 'UNSUPPORTED_SCOPE', `Unsupported scope '${String(s)}'`);
      }
    }

    const resolvedVerticals = Array.isArray(verticalLimits) ? verticalLimits : [...SUPPORTED_VERTICALS];
    if (resolvedVerticals.length === 0) {
      throw new LoginSimError(422, 'INVALID_VERTICAL_LIMITS', 'vertical_limits must be non-empty');
    }
    for (const v of resolvedVerticals) {
      if (!SUPPORTED_VERTICALS.includes(v)) {
        throw new LoginSimError(422, 'UNSUPPORTED_VERTICAL', `Unsupported vertical '${String(v)}'`);
      }
    }

    const caps = valueCaps && typeof valueCaps === 'object' ? valueCaps : { max_amount_bdt: 10000 };
    if (
      typeof caps.max_amount_bdt !== 'number' ||
      !Number.isFinite(caps.max_amount_bdt) ||
      caps.max_amount_bdt < 0
    ) {
      throw new LoginSimError(422, 'INVALID_VALUE_CAPS', 'value_caps.max_amount_bdt must be a non-negative finite number');
    }

    const dims = Array.isArray(requestedDimensions) ? requestedDimensions : ['activity_tier', 'completion_ratio'];
    for (const d of dims) {
      if (!ALLOWED_SCORE_DIMENSIONS.includes(d)) {
        throw new LoginSimError(403, 'FORBIDDEN_DIMENSION', `Dimension '${String(d)}' is not allowed`);
      }
    }

    if (!Number.isFinite(issuedAtMs) || !Number.isFinite(expiresAtMs) || expiresAtMs <= issuedAtMs) {
      throw new LoginSimError(422, 'INVALID_EXPIRY', 'expires_at must be strictly after issued_at');
    }

    return {
      scopes: [...new Set(scopes)],
      vertical_limits: [...new Set(resolvedVerticals)],
      value_caps: { ...caps },
      requested_dimensions: [...new Set(dims)],
    };
  }

  /**
   * Create a human device-approved mandate (design note §2 & §3).
   * Enforces:
   *  - No agent self-granting (signature must come from a human device key)
   *  - Step-0 inline SIM verification if device/SIM not yet verified
   *  - §3A 24h cooling-off & pre-fallback grant block
   */
  createMandate(input = {}) {
    const {
      user_id,
      device_id,
      agent_id,
      app_id = null,
      scopes,
      vertical_limits,
      value_caps,
      requested_dimensions,
      issued_at,
      expires_at,
      granting_device_signature,
      sim_otp = null,
      grant_request_id = null,
    } = input;

    if (!user_id || !device_id || !agent_id) {
      throw new LoginSimError(422, 'MISSING_FIELDS', 'user_id, device_id, and agent_id are required');
    }
    if (this.identityRoot.getAgent(device_id) || device_id === agent_id) {
      throw new LoginSimError(403, 'AGENT_SELF_GRANT_FORBIDDEN', 'Agents cannot self-grant or approve mandates');
    }

    const user = this.identityRoot.getUser(user_id);
    if (!user) {
      throw new LoginSimError(404, 'USER_NOT_FOUND', `Unknown user '${user_id}'`);
    }
    const agent = this.identityRoot.getAgent(agent_id);
    if (!agent) {
      throw new LoginSimError(404, 'AGENT_NOT_FOUND', `Unknown agent '${agent_id}'`);
    }

    // Step-0 inline SIM verification if first-ever approval
    let stepsUsed = 2; // consent sheet + device key approval (after step 1 app tap -> 3 steps total)
    if (!user.sim_verified) {
      if (!sim_otp) {
        throw new LoginSimError(403, 'SIM_VERIFICATION_REQUIRED', 'First-ever approval requires inline SIM verification OTP');
      }
      this._consumeSimOtp(user_id, user.sim_phone, sim_otp);
      this.identityRoot.markSimVerified(user_id);
      stepsUsed = 3;
    }

    let grantRequestCreatedAtMs = null;
    if (grant_request_id) {
      const greq = this.db
        .prepare('SELECT * FROM grant_requests WHERE grant_request_id = ? AND user_id = ?')
        .get(grant_request_id, user_id);
      if (!greq) {
        throw new LoginSimError(404, 'GRANT_REQUEST_NOT_FOUND', `Unknown grant_request_id '${grant_request_id}'`);
      }
      grantRequestCreatedAtMs = greq.requested_at_ms;
    }

    const eligibility = this.identityRoot.checkDeviceCanApprove(user_id, device_id, grantRequestCreatedAtMs);
    if (!eligibility.allowed) {
      throw new LoginSimError(403, eligibility.code, eligibility.reason);
    }

    const nowMs = this.now();
    const resolvedIssuedAt = issued_at || new Date(nowMs).toISOString();
    const issuedAtMs = Date.parse(resolvedIssuedAt);
    const expiresAtMs = expires_at ? Date.parse(expires_at) : issuedAtMs + 7 * 24 * 60 * 60 * 1000;
    const resolvedExpiresAt = expires_at || new Date(expiresAtMs).toISOString();

    const normalized = this._validateGrantInputs({
      scopes,
      verticalLimits: vertical_limits,
      valueCaps: value_caps,
      requestedDimensions: requested_dimensions,
      issuedAtMs,
      expiresAtMs,
    });

    const signPayload = buildGrantSignPayload({
      user_id,
      device_id,
      agent_id,
      agent_key_fingerprint: agent.agent_key_fingerprint,
      app_id,
      scopes: normalized.scopes,
      vertical_limits: normalized.vertical_limits,
      value_caps: normalized.value_caps,
      requested_dimensions: normalized.requested_dimensions,
      issued_at: resolvedIssuedAt,
      expires_at: resolvedExpiresAt,
    });

    const sigCheck = this.identityRoot.verifyDeviceSignature(
      user_id,
      device_id,
      GRANT_DOMAIN_TAG,
      signPayload,
      granting_device_signature
    );
    if (!sigCheck.valid) {
      throw new LoginSimError(
        403,
        sigCheck.code || 'INVALID_DEVICE_SIGNATURE',
        `Device hybrid signature failed: ${sigCheck.errors.join('; ')}`
      );
    }

    const mandateId = randomId('mdt');
    this.db
      .prepare(
        `INSERT INTO mandates (
          mandate_id, user_id, device_id, granting_device_pub_key_json,
          agent_id, agent_key_fingerprint, agent_pub_key_json, app_id,
          scopes_json, vertical_limits_json, value_caps_json, requested_dimensions_json,
          issued_at, expires_at, issued_at_ms, expires_at_ms,
          alg_id, granting_device_signature_json, revoked, created_via_recovery_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`
      )
      .run(
        mandateId,
        user_id,
        device_id,
        JSON.stringify(eligibility.device.public_key),
        agent_id,
        agent.agent_key_fingerprint,
        JSON.stringify(agent.agent_public_key),
        app_id,
        JSON.stringify(normalized.scopes),
        JSON.stringify(normalized.vertical_limits),
        JSON.stringify(normalized.value_caps),
        JSON.stringify(normalized.requested_dimensions),
        resolvedIssuedAt,
        resolvedExpiresAt,
        issuedAtMs,
        expiresAtMs,
        HYBRID_ALG_ID,
        JSON.stringify(granting_device_signature),
        eligibility.device.recovery_id || null
      );

    if (grant_request_id) {
      this.db
        .prepare("UPDATE grant_requests SET status = 'APPROVED' WHERE grant_request_id = ?")
        .run(grant_request_id);
    }

    const mandate = this.getMandate(mandateId);
    return {
      ...H02_SIMULATION_BANNER,
      steps_used: stepsUsed,
      mandate,
    };
  }

  _rowToMandate(row) {
    if (!row) return null;
    return {
      mandate_id: row.mandate_id,
      user_id: row.user_id,
      device_id: row.device_id,
      granting_device_pub_key: JSON.parse(row.granting_device_pub_key_json),
      agent_id: row.agent_id,
      agent_key_fingerprint: row.agent_key_fingerprint,
      agent_pub_key: JSON.parse(row.agent_pub_key_json),
      app_id: row.app_id,
      scopes: JSON.parse(row.scopes_json),
      vertical_limits: JSON.parse(row.vertical_limits_json),
      value_caps: JSON.parse(row.value_caps_json),
      requested_dimensions: JSON.parse(row.requested_dimensions_json),
      issued_at: row.issued_at,
      expires_at: row.expires_at,
      issued_at_ms: row.issued_at_ms,
      expires_at_ms: row.expires_at_ms,
      alg_id: row.alg_id,
      granting_device_signature: JSON.parse(row.granting_device_signature_json),
      revoked: row.revoked === 1,
      revoked_at: row.revoked_at,
      revoked_by: row.revoked_by,
      revocation_reason: row.revocation_reason,
      created_via_recovery_id: row.created_via_recovery_id,
    };
  }

  getMandate(mandateId) {
    const row = this.db.prepare('SELECT * FROM mandates WHERE mandate_id = ?').get(mandateId);
    return this._rowToMandate(row);
  }

  listMandatesForUser(userId) {
    const rows = this.db
      .prepare('SELECT * FROM mandates WHERE user_id = ? ORDER BY issued_at_ms DESC, mandate_id ASC')
      .all(userId);
    return rows.map((r) => this._rowToMandate(r));
  }

  listMandatesForAgent(agentId) {
    const rows = this.db
      .prepare('SELECT * FROM mandates WHERE agent_id = ? ORDER BY issued_at_ms DESC, mandate_id ASC')
      .all(agentId);
    return rows.map((r) => this._rowToMandate(r));
  }

  /**
   * Mandates can ONLY shrink in scope via API; widening is strictly forbidden (design.md §5 & §3A).
   */
  narrowMandateScopes({ mandateId, userId, deviceId, newScopes, deviceSignature }) {
    const mandate = this.getMandate(mandateId);
    if (!mandate) {
      throw new LoginSimError(404, 'MANDATE_NOT_FOUND', `Unknown mandate '${mandateId}'`);
    }
    if (mandate.user_id !== userId) {
      throw new LoginSimError(403, 'FORBIDDEN', 'Cannot modify another user mandate');
    }
    if (!Array.isArray(newScopes) || newScopes.length === 0) {
      throw new LoginSimError(422, 'INVALID_SCOPES', 'newScopes must be a non-empty array');
    }
    for (const s of newScopes) {
      if (!mandate.scopes.includes(s)) {
        throw new LoginSimError(
          403,
          'SCOPE_WIDENING_FORBIDDEN',
          `Cannot widen mandate '${mandateId}' with scope '${s}'; widening requires a fresh human approval`
        );
      }
    }
    const eligibility = this.identityRoot.checkDeviceCanApprove(userId, deviceId);
    if (!eligibility.allowed) {
      throw new LoginSimError(403, eligibility.code, eligibility.reason);
    }
    const sigCheck = this.identityRoot.verifyDeviceSignature(
      userId,
      deviceId,
      'FAIR-LOGIN-NARROW-V1:',
      { mandate_id: mandateId, new_scopes: [...newScopes].sort() },
      deviceSignature
    );
    if (!sigCheck.valid) {
      throw new LoginSimError(403, 'INVALID_DEVICE_SIGNATURE', sigCheck.errors.join('; '));
    }
    const deduped = [...new Set(newScopes)];
    this.db
      .prepare('UPDATE mandates SET scopes_json = ? WHERE mandate_id = ?')
      .run(JSON.stringify(deduped), mandateId);
    return this.getMandate(mandateId);
  }

  /**
   * Explicit non-goal guard: silent or fallback widening of existing mandates is always forbidden.
   */
  widenMandate() {
    throw new LoginSimError(
      403,
      'SCOPE_WIDENING_FORBIDDEN',
      'Existing mandates cannot be widened (even after §3A recovery cooling-off)'
    );
  }

  /**
   * Instant mandate revocation (zero grace window).
   * Allowed actors: the mandate's human user (via active device signature) or platform safety.
   */
  revokeMandate({ mandate_id, actor_type, actor_id, device_id = null, actor_signature = null, reason = null } = {}) {
    if (!mandate_id || !actor_type || !actor_id) {
      throw new LoginSimError(422, 'MISSING_FIELDS', 'mandate_id, actor_type, and actor_id are required');
    }
    const mandate = this.getMandate(mandate_id);
    if (!mandate) {
      throw new LoginSimError(404, 'MANDATE_NOT_FOUND', `Unknown mandate '${mandate_id}'`);
    }

    if (actor_type === 'agent') {
      throw new LoginSimError(403, 'AGENT_REVOKE_FORBIDDEN', 'Agents cannot revoke mandates via this path');
    }
    if (actor_type === 'user') {
      if (actor_id !== mandate.user_id) {
        throw new LoginSimError(403, 'FORBIDDEN', 'User cannot revoke another user mandate');
      }
      if (!device_id || !actor_signature) {
        throw new LoginSimError(401, 'SIGNATURE_REQUIRED', 'User revocation requires device_id and actor_signature');
      }
      const sigCheck = this.identityRoot.verifyDeviceSignature(
        actor_id,
        device_id,
        REVOKE_DOMAIN_TAG,
        { mandate_id, actor_id, reason: reason ?? null },
        actor_signature
      );
      if (!sigCheck.valid) {
        throw new LoginSimError(403, 'INVALID_DEVICE_SIGNATURE', sigCheck.errors.join('; '));
      }
    } else if (actor_type === 'platform_safety') {
      if (!this.platformSafetyActorIds.has(actor_id)) {
        throw new LoginSimError(403, 'FORBIDDEN', `Unauthorized platform_safety actor '${actor_id}'`);
      }
    } else {
      throw new LoginSimError(422, 'INVALID_ACTOR_TYPE', `Unsupported actor_type '${String(actor_type)}'`);
    }

    const revokedAt = new Date(this.now()).toISOString();
    this.db
      .prepare(
        `UPDATE mandates
         SET revoked = 1, revoked_at = ?, revoked_by = ?, revocation_reason = ?
         WHERE mandate_id = ?`
      )
      .run(revokedAt, `${actor_type}:${actor_id}`, reason ?? null, mandate_id);

    return {
      mandate_id,
      revoked: true,
      revoked_at: revokedAt,
      revoked_by: `${actor_type}:${actor_id}`,
      grace_window_seconds: 0,
    };
  }

  /**
   * Verify mandate's stored granting device signature via crypto-wrapper.js.
   */
  verifyMandateSignature(mandate) {
    const payload = buildGrantSignPayload({
      user_id: mandate.user_id,
      device_id: mandate.device_id,
      agent_id: mandate.agent_id,
      agent_key_fingerprint: mandate.agent_key_fingerprint,
      app_id: mandate.app_id,
      scopes: mandate.scopes,
      vertical_limits: mandate.vertical_limits,
      value_caps: mandate.value_caps,
      requested_dimensions: mandate.requested_dimensions,
      issued_at: mandate.issued_at,
      expires_at: mandate.expires_at,
    });
    return verifyHybridPayload(
      this.identityRoot.wrapper,
      mandate.granting_device_pub_key,
      GRANT_DOMAIN_TAG,
      payload,
      mandate.granting_device_signature
    );
  }

  // ============================================================================
  // §3A Simulated Password + SIM OTP Fallback (Human-only, NOT a 6th endpoint)
  // ============================================================================

  enrollHumanPassword({ userId, subjectType = 'human', password, passwordHint = null, securityQuestion = null } = {}) {
    if (subjectType === 'agent' || this.identityRoot.getAgent(userId)) {
      throw new LoginSimError(403, 'AGENT_FALLBACK_FORBIDDEN', 'Agents have no password and no §3A fallback');
    }
    if (passwordHint !== null && passwordHint !== undefined) {
      throw new LoginSimError(422, 'PASSWORD_HINTS_FORBIDDEN', 'Password hints are prohibited by §3A');
    }
    if (securityQuestion !== null && securityQuestion !== undefined) {
      throw new LoginSimError(422, 'SECURITY_QUESTIONS_FORBIDDEN', 'Security questions are prohibited by §3A');
    }
    const user = this.identityRoot.getUser(userId);
    if (!user) {
      throw new LoginSimError(404, 'USER_NOT_FOUND', `Unknown human user '${userId}'`);
    }
    if (typeof password !== 'string' || password.length < 10) {
      throw new LoginSimError(422, 'WEAK_PASSWORD', 'Password must be at least 10 characters');
    }
    if (SIMULATED_BREACH_CORPUS.has(password.toLowerCase())) {
      throw new LoginSimError(422, 'BREACHED_PASSWORD', 'Password appears in simulated breach corpus');
    }

    const hash = this.kdfProvider.hashPassword(password);
    this.db
      .prepare(
        `INSERT INTO password_credentials (user_id, kdf_algorithm, password_hash, updated_at_ms)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(user_id) DO UPDATE SET
           kdf_algorithm = excluded.kdf_algorithm,
           password_hash = excluded.password_hash,
           updated_at_ms = excluded.updated_at_ms`
      )
      .run(userId, this.kdfProvider.algorithm, hash, this.now());

    return {
      user_id: userId,
      kdf_algorithm: this.kdfProvider.algorithm,
      enrolled: true,
    };
  }

  issueSimOtp(userId) {
    if (this.identityRoot.getAgent(userId)) {
      throw new LoginSimError(403, 'AGENT_FALLBACK_FORBIDDEN', 'Agents have no SIM credential or §3A fallback');
    }
    const user = this.identityRoot.getUser(userId);
    if (!user) {
      throw new LoginSimError(404, 'USER_NOT_FOUND', `Unknown human user '${userId}'`);
    }
    const otpId = randomId('otp');
    const code = randomOtpCode();
    const nowMs = this.now();
    const expiresAtMs = nowMs + 5 * 60 * 1000;
    this.db
      .prepare(
        `INSERT INTO sim_otps (otp_id, user_id, phone, otp_code, issued_at_ms, expires_at_ms, consumed)
         VALUES (?, ?, ?, ?, ?, ?, 0)`
      )
      .run(otpId, userId, user.sim_phone, code, nowMs, expiresAtMs);
    return {
      otp_id: otpId,
      user_id: userId,
      phone: user.sim_phone,
      otp_code: code,
      expires_at_ms: expiresAtMs,
    };
  }

  _consumeSimOtp(userId, phone, otpCode) {
    const nowMs = this.now();
    const row = this.db
      .prepare(
        `SELECT * FROM sim_otps
         WHERE user_id = ? AND phone = ? AND otp_code = ? AND consumed = 0
         ORDER BY issued_at_ms DESC LIMIT 1`
      )
      .get(userId, phone, String(otpCode));
    if (!row) {
      throw new LoginSimError(403, 'INVALID_SIM_OTP', 'Valid SIM OTP is required');
    }
    if (nowMs > row.expires_at_ms) {
      throw new LoginSimError(403, 'SIM_OTP_EXPIRED', 'SIM OTP has expired');
    }
    this.db.prepare('UPDATE sim_otps SET consumed = 1 WHERE otp_id = ?').run(row.otp_id);
    return row;
  }

  /**
   * §3A Fallback: requires BOTH password AND SIM OTP.
   * Enrolls a replacement device key into 24h cooling-off, notifies existing devices/agents,
   * and returns the recovery record.
   */
  initiatePasswordFallback({ userId, subjectType = 'human', password, simOtp = null, newDeviceId = null, newDeviceSeed = null } = {}) {
    if (subjectType === 'agent' || this.identityRoot.getAgent(userId)) {
      throw new LoginSimError(403, 'AGENT_FALLBACK_FORBIDDEN', '§3A password fallback is strictly human-only');
    }
    const user = this.identityRoot.getUser(userId);
    if (!user) {
      throw new LoginSimError(404, 'USER_NOT_FOUND', `Unknown human user '${userId}'`);
    }
    const cred = this.db.prepare('SELECT * FROM password_credentials WHERE user_id = ?').get(userId);
    if (!cred) {
      throw new LoginSimError(403, 'PASSWORD_NOT_ENROLLED', 'No §3A fallback password enrolled');
    }
    if (typeof password !== 'string' || !this.kdfProvider.verifyPassword(password, cred.password_hash)) {
      throw new LoginSimError(401, 'INVALID_PASSWORD', 'Invalid fallback password');
    }
    if (!simOtp) {
      throw new LoginSimError(
        403,
        'SIM_OTP_REQUIRED',
        '§3A requires password + SIM OTP; password alone is never sufficient'
      );
    }
    this._consumeSimOtp(userId, user.sim_phone, simOtp);

    const recoveryId = randomId('rec');
    const fallbackStartedAtMs = this.now();
    const enrolled = this.identityRoot.enrollRecoveredDeviceKey({
      userId,
      newDeviceId,
      recoveryId,
      fallbackStartedAtMs,
      seed: newDeviceSeed,
    });

    this.db
      .prepare(
        `INSERT INTO recovery_enrollments (
          recovery_id, user_id, new_device_id, fallback_started_at_ms, cooling_off_until_ms, status
        ) VALUES (?, ?, ?, ?, ?, 'COOLING_OFF')`
      )
      .run(recoveryId, userId, enrolled.device_id, fallbackStartedAtMs, enrolled.cooling_off_until_ms);

    const existingAgents = this.listMandatesForUser(userId).map((m) => m.agent_id);
    return {
      ...enrolled,
      kdf_algorithm: cred.kdf_algorithm,
      notified_agents: [...new Set(existingAgents)],
      fallback_started_at_ms: fallbackStartedAtMs,
    };
  }

  /**
   * Cancel a pending §3A device enrollment from an existing active device.
   */
  cancelPasswordFallback({ userId, recoveryId, cancellingDeviceId, deviceSignature } = {}) {
    if (!userId || !recoveryId || !cancellingDeviceId || !deviceSignature) {
      throw new LoginSimError(422, 'MISSING_FIELDS', 'userId, recoveryId, cancellingDeviceId, and deviceSignature are required');
    }
    const sigCheck = this.identityRoot.verifyDeviceSignature(
      userId,
      cancellingDeviceId,
      RECOVERY_CANCEL_DOMAIN_TAG,
      { user_id: userId, recovery_id: recoveryId, cancelling_device_id: cancellingDeviceId },
      deviceSignature
    );
    if (!sigCheck.valid) {
      throw new LoginSimError(403, 'INVALID_DEVICE_SIGNATURE', sigCheck.errors.join('; '));
    }

    const res = this.identityRoot.cancelRecoveredDevice({
      userId,
      recoveryId,
      cancellingDeviceId,
    });
    if (!res.ok) {
      throw new LoginSimError(403, res.code, res.reason || `Cannot cancel recovery '${recoveryId}'`);
    }

    this.db
      .prepare(
        `UPDATE recovery_enrollments
         SET status = 'CANCELLED', cancelled_by_device_id = ?
         WHERE recovery_id = ?`
      )
      .run(cancellingDeviceId, recoveryId);

    return res;
  }
}

module.exports = {
  GRANT_DOMAIN_TAG,
  REVOKE_DOMAIN_TAG,
  RECOVERY_CANCEL_DOMAIN_TAG,
  SUPPORTED_SCOPES,
  SUPPORTED_VERTICALS,
  ALLOWED_SCORE_DIMENSIONS,
  LoginSimError,
  MandateStore,
  createArgon2idKdfProvider,
  createScryptFallbackKdfProvider,
  createDefaultKdfProvider,
  buildGrantSignPayload,
  canonicalizeJson,
  randomId,
};
