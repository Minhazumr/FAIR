'use strict';

const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
  UnauthorizedError,
} = require('./errors');
const { validatePartyBinding, ensurePartyIdColumn, bindingFields, assertBoundParty, assertBoundCommitment, assertBoundReceiptBundle, assertPartyScopedOnly } = require('./party-binding');
const { SENSITIVE_SCOPES, validateExpiresAt, isExpired, ensureKeyExpiryAudit, recordAuditEvent, listAuditEvents, withAuditTransaction } = require('./key-expiry-audit');

const VALID_ROLES = Object.freeze(['client', 'service', 'admin']);

const VALID_SCOPES = Object.freeze([
  'engine:write', 'resolver:read', 'resolver:write',
  'recorder:events:write', 'recorder:batches:write', 'recorder:read',
  'recorder:verify', 'router:read', 'auth:keys:read', 'auth:keys:write',
]);

const VALID_SCOPE_SET = new Set(VALID_SCOPES);

const DEFAULT_ROLE_SCOPES = Object.freeze({
  client: Object.freeze([
    'resolver:read',
    'resolver:write',
    'recorder:read',
    'recorder:verify',
    'router:read',
  ]),
  service: Object.freeze([
    'engine:write',
    'resolver:read',
    'resolver:write',
    'recorder:events:write',
    'recorder:batches:write',
    'recorder:read',
    'recorder:verify',
    'router:read',
  ]),
  admin: Object.freeze([
    'engine:write',
    'resolver:read',
    'resolver:write',
    'recorder:batches:write',
    'recorder:read',
    'recorder:verify',
    'router:read',
    'auth:keys:read',
    'auth:keys:write',
  ]),
});

const API_KEYS_DDL = `
  CREATE TABLE IF NOT EXISTS api_keys (
    key_id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    key_salt TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    label TEXT,
    party_id TEXT, expires_at TEXT, -- nullable binding/expiry; NULL = legacy unbound/no expiry
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    revocation_reason TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_api_keys_role
    ON api_keys (role, revoked_at);
`;

function parseKeyList(raw) {
  if (raw === undefined || raw === null) {
    return [];
  }
  if (Array.isArray(raw)) {
    return raw.filter((item) => {
      if (typeof item === 'string') return item.trim().length > 0;
      return item !== null && typeof item === 'object';
    });
  }
  return String(raw)
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function hashApiKey(rawKey, saltHex) {
  return crypto
    .createHmac('sha256', Buffer.from(saltHex, 'hex'))
    .update(rawKey, 'utf8')
    .digest('hex');
}

function verifyApiKeyDigest(rawKey, row) {
  if (
    typeof rawKey !== 'string' ||
    !row ||
    typeof row.key_salt !== 'string' ||
    typeof row.key_hash !== 'string' ||
    !/^[0-9a-f]{32,}$/i.test(row.key_salt) ||
    !/^[0-9a-f]{64}$/i.test(row.key_hash)
  ) {
    return false;
  }
  const expectedBuf = Buffer.from(row.key_hash, 'hex');
  const candidateBuf = crypto
    .createHmac('sha256', Buffer.from(row.key_salt, 'hex'))
    .update(rawKey, 'utf8')
    .digest();
  if (candidateBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(candidateBuf, expectedBuf);
}

// Generated keys embed their key_id: fair_k_<key_id>.<48-hex secret>.
// key_id is a public identifier (returned in key metadata), not secret
// material, so authenticate() fetches one row by primary key instead
// of HMAC-verifying every row (joint fix (b), rows 1320-1323); legacy
// supplied/bootstrap keys keep the full scan until rotated.
const EMBEDDED_KEY_RE = /^fair_k_([A-Za-z0-9_-]{1,64})\.([0-9a-f]{48})$/;
const SAFE_KEY_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
// Fixed dummy row so an unknown embedded key_id costs the same single
// HMAC + timingSafeEqual as a known one (no existence shortcut).
const DUMMY_KEY_ROW = Object.freeze({ key_salt: '00'.repeat(16), key_hash: '00'.repeat(32) });

function parseEmbeddedKeyId(rawKey) {
  if (typeof rawKey !== 'string') return null;
  const match = rawKey.match(EMBEDDED_KEY_RE);
  return match ? match[1] : null;
}

function validateRole(role) {
  if (typeof role !== 'string' || !VALID_ROLES.includes(role)) {
    throw new BadRequestError(
      'INVALID_ROLE',
      `role must be one of: ${VALID_ROLES.join(', ')}`
    );
  }
  return role;
}

function normalizeAndValidateScopes(role, scopes) {
  validateRole(role);
  if (scopes === undefined || scopes === null) {
    return [...DEFAULT_ROLE_SCOPES[role]];
  }
  if (!Array.isArray(scopes) || scopes.length === 0) {
    throw new BadRequestError(
      'INVALID_SCOPE',
      'scopes must be a non-empty array of valid scope strings'
    );
  }
  const allowedForRole = new Set(DEFAULT_ROLE_SCOPES[role]);
  const deduped = [];
  const seen = new Set();
  for (const scope of scopes) {
    if (typeof scope !== 'string' || !VALID_SCOPE_SET.has(scope)) {
      throw new BadRequestError('INVALID_SCOPE', `Unknown API key scope '${scope}'`);
    }
    if (!allowedForRole.has(scope)) {
      throw new BadRequestError(
        'INVALID_SCOPE',
        `Scope '${scope}' is not permitted for role '${role}'`
      );
    }
    if (!seen.has(scope)) {
      seen.add(scope);
      deduped.push(scope);
    }
  }
  return deduped;
}

function extractApiKey(req) {
  const headers = req && req.headers ? req.headers : {};
  const xApiKey = headers['x-api-key'];
  if (typeof xApiKey === 'string' && xApiKey.trim().length > 0) {
    return xApiKey.trim();
  }
  if (Array.isArray(xApiKey) && typeof xApiKey[0] === 'string' && xApiKey[0].trim().length > 0) {
    return xApiKey[0].trim();
  }

  const authHeader = headers.authorization;
  const authStr = Array.isArray(authHeader) ? authHeader[0] : authHeader;
  if (typeof authStr === 'string') {
    const match = authStr.match(/^Bearer\s+(.+)$/i);
    if (match && match[1].trim().length > 0) {
      return match[1].trim();
    }
  }
  return null;
}

function rowToKeyMetadata(row) {
  return {
    key_id: row.key_id,
    role: row.role,
    scopes: JSON.parse(row.scopes_json),
    label: row.label ?? null,
    ...bindingFields(row), expires_at: row.expires_at ?? null,
    created_at: row.created_at,
    revoked_at: row.revoked_at ?? null,
    revocation_reason: row.revocation_reason ?? null,
  };
}

/**
 * Create an API-key authenticator backed by SQLite hashed-at-rest storage
 * using salted HMAC-SHA256 digests, constant-time comparison, per-key scopes,
 * and revocation support. Fails closed when no API keys are configured.
 *
 * @param {object} [apiKeys]
 * @param {{ db?: import('node:sqlite').DatabaseSync, now?: () => string }} [options]
 */
function createAuthenticator(apiKeys = {}, options = {}) {
  const db = options.db || new DatabaseSync(':memory:');
  db.exec(API_KEYS_DDL); ensurePartyIdColumn(db); ensureKeyExpiryAudit(db);

  const nowIsoFn = typeof options.now === 'function' ? options.now : () => new Date().toISOString();

  const stmtListAllRows = db.prepare('SELECT * FROM api_keys ORDER BY created_at ASC, key_id ASC');
  const stmtGetById = db.prepare('SELECT * FROM api_keys WHERE key_id = ?');
  const stmtCountRows = db.prepare('SELECT COUNT(*) AS cnt FROM api_keys');
  const stmtInsert = db.prepare(`
    INSERT INTO api_keys (
      key_id, role, scopes_json, key_salt, key_hash, label, party_id, expires_at, created_at, revoked_at, revocation_reason
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
  `);
  const stmtRevoke = db.prepare(`
    UPDATE api_keys
    SET revoked_at = ?, revocation_reason = ?
    WHERE key_id = ? AND revoked_at IS NULL
  `);

  function registerHashedEntry({ key_id, role, scopes, key_salt, key_hash, label = null, party_id = null, expires_at = null }) {
    validateRole(role); const boundPartyId = validatePartyBinding(party_id); const expiresAt = validateExpiresAt(expires_at);
    const normalizedScopes = normalizeAndValidateScopes(role, scopes);
    if (typeof key_salt !== 'string' || !/^[0-9a-f]{32,}$/i.test(key_salt)) {
      throw new BadRequestError('INVALID_FIELD', 'key_salt must be a hex string of at least 16 bytes');
    }
    if (typeof key_hash !== 'string' || !/^[0-9a-f]{64}$/i.test(key_hash)) {
      throw new BadRequestError('INVALID_FIELD', 'key_hash must be a 64-char SHA-256 hex digest');
    }
    const keyId =
      typeof key_id === 'string' && key_id.trim().length > 0
        ? key_id.trim()
        : `key_${crypto.randomBytes(12).toString('hex')}`;
    const existing = stmtGetById.get(keyId);
    if (existing) {
      return rowToKeyMetadata(existing);
    }
    const createdAt = nowIsoFn();
    stmtInsert.run(
      keyId,
      role,
      JSON.stringify(normalizedScopes),
      key_salt.toLowerCase(),
      key_hash.toLowerCase(),
      label,
      boundPartyId, expiresAt,
      createdAt
    );
    return rowToKeyMetadata(stmtGetById.get(keyId));
  }

  function createKey({ key, key_id, role, scopes, label = null, party_id = null, expires_at = null, actor_key_id = null } = {}) {
    validateRole(role); const boundPartyId = validatePartyBinding(party_id); const expiresAt = validateExpiresAt(expires_at);
    const normalizedScopes = normalizeAndValidateScopes(role, scopes);
    const keyId =
      typeof key_id === 'string' && key_id.trim().length > 0
        ? key_id.trim()
        : `key_${crypto.randomBytes(12).toString('hex')}`;
    const rawKey =
      key !== undefined && key !== null
        ? String(key).trim()
        : SAFE_KEY_ID_RE.test(keyId)
          ? `fair_k_${keyId}.${crypto.randomBytes(24).toString('hex')}`
          : `fair_k_${crypto.randomBytes(24).toString('hex')}`;
    if (rawKey.length === 0) {
      throw new BadRequestError('INVALID_FIELD', 'API key must not be empty');
    }

    if (stmtGetById.get(keyId)) {
      throw new ConflictError('API_KEY_EXISTS', `API key '${keyId}' already exists`);
    }

    const saltHex = crypto.randomBytes(16).toString('hex');
    const hashHex = hashApiKey(rawKey, saltHex);
    const createdAt = nowIsoFn();

    try {
      withAuditTransaction(db, () => {
        stmtInsert.run(keyId, role, JSON.stringify(normalizedScopes), saltHex, hashHex, label ?? null, boundPartyId, expiresAt, createdAt);
        recordAuditEvent(db, { event_type: 'key.created', actor_key_id, subject_key_id: keyId, detail: { role, party_id: boundPartyId, expires_at: expiresAt }, created_at: createdAt });
      });
    } catch (err) {
      if (err && typeof err.message === 'string' && err.message.includes('UNIQUE constraint failed')) {
        throw new ConflictError('API_KEY_EXISTS', 'API key already registered');
      }
      throw err;
    }

    return {
      key_id: keyId,
      api_key: rawKey,
      role,
      scopes: normalizedScopes,
      label: label ?? null,
      ...bindingFields({ party_id: boundPartyId }), expires_at: expiresAt,
      created_at: createdAt,
      revoked_at: null,
    };
  }

  function bootstrapEntry(role, item) {
    if (typeof item === 'string') {
      const trimmed = item.trim();
      if (!trimmed) return;
      const existingRows = stmtListAllRows.all();
      const alreadyPresent = existingRows.some(
        (row) => row.role === role && verifyApiKeyDigest(trimmed, row)
      );
      if (!alreadyPresent) {
        createKey({ key: trimmed, role, label: `bootstrap:${role}` });
      }
      return;
    }

    if (item && typeof item === 'object') {
      const targetRole = item.role || role;
      if (item.key_hash && item.key_salt) {
        registerHashedEntry({
          key_id: item.key_id,
          role: targetRole,
          scopes: item.scopes,
          key_salt: item.key_salt,
          key_hash: item.key_hash,
          label: item.label ?? `bootstrap:${targetRole}`,
          party_id: item.party_id ?? null, expires_at: item.expires_at ?? null,
        });
        return;
      }
      if (typeof item.key === 'string' && item.key.trim().length > 0) {
        const trimmed = item.key.trim();
        const existingRows = stmtListAllRows.all();
        const alreadyPresent = existingRows.some(
          (row) => row.role === targetRole && verifyApiKeyDigest(trimmed, row)
        );
        if (!alreadyPresent) {
          createKey({
            key: trimmed,
            key_id: item.key_id,
            role: targetRole,
            scopes: item.scopes,
            label: item.label ?? `bootstrap:${targetRole}`,
            party_id: item.party_id ?? null, expires_at: item.expires_at ?? null,
          });
        }
      }
    }
  }

  if (apiKeys && typeof apiKeys === 'object') {
    for (const role of VALID_ROLES) {
      for (const item of parseKeyList(apiKeys[role])) {
        bootstrapEntry(role, item);
      }
    }
    if (Array.isArray(apiKeys.keys)) {
      for (const descriptor of apiKeys.keys) {
        if (descriptor && typeof descriptor === 'object' && descriptor.role) {
          bootstrapEntry(descriptor.role, descriptor);
        }
      }
    }
  }

  function listKeys() {
    return stmtListAllRows.all().map(rowToKeyMetadata);
  }

  function revokeKey(keyId, reason = null, actor_key_id = null) {
    if (typeof keyId !== 'string' || keyId.trim().length === 0) {
      throw new BadRequestError('INVALID_FIELD', 'key_id is required');
    }
    const existing = stmtGetById.get(keyId);
    if (!existing) {
      throw new NotFoundError('API_KEY_NOT_FOUND', `API key '${keyId}' not found`);
    }
    if (existing.revoked_at !== null) {
      throw new ConflictError('API_KEY_ALREADY_REVOKED', `API key '${keyId}' is already revoked`);
    }
    const revokedAt = nowIsoFn();
    withAuditTransaction(db, () => {
      const res = stmtRevoke.run(revokedAt, reason ?? null, keyId);
      if (res.changes !== 1) throw new ConflictError('API_KEY_ALREADY_REVOKED', `API key '${keyId}' is already revoked`);
      recordAuditEvent(db, { event_type: 'key.revoked', actor_key_id, subject_key_id: keyId, detail: { reason: reason ?? null }, created_at: revokedAt });
    });
    return rowToKeyMetadata(stmtGetById.get(keyId));
  }

  function authenticate(req) {
    if (stmtCountRows.get().cnt === 0) {
      throw new UnauthorizedError('UNAUTHORIZED', 'API authentication is not configured');
    }

    const candidate = extractApiKey(req);
    if (!candidate) {
      throw new UnauthorizedError('UNAUTHORIZED', 'Missing API key');
    }

    const activeMatches = [];
    let revokedMatch = false; let expiredMatch = false; const nowIso = nowIsoFn();

    // Indexed path: a generated key names its key_id, so fetch that
    // one row by primary key. Unknown id verifies against a dummy row
    // so the HMAC work is identical. Legacy supplied/bootstrap keys
    // (no embedded id) keep the full scan. Either way every candidate
    // row is verified with timingSafeEqual and nothing short-circuits
    // on first match or revocation.
    const embeddedKeyId = parseEmbeddedKeyId(candidate);
    let rows;
    if (embeddedKeyId !== null) {
      const row = stmtGetById.get(embeddedKeyId);
      rows = row ? [row] : [];
      if (!row) verifyApiKeyDigest(candidate, DUMMY_KEY_ROW);
    } else {
      rows = stmtListAllRows.all();
    }
    for (const row of rows) {
      if (verifyApiKeyDigest(candidate, row)) {
        if (row.revoked_at !== null) {
          revokedMatch = true;
        } else if (isExpired(row, nowIso)) {
          expiredMatch = true;
        } else {
          activeMatches.push({
            key_id: row.key_id,
            role: row.role,
            party_id: row.party_id ?? null, expires_at: row.expires_at ?? null,
            scopes: new Set(JSON.parse(row.scopes_json)),
          });
        }
      }
    }

    if (activeMatches.length === 0) {
      if (revokedMatch) {
        throw new UnauthorizedError('API_KEY_REVOKED', 'API key has been revoked');
      }
      if (expiredMatch) {
        throw new UnauthorizedError('API_KEY_EXPIRED', 'API key has expired');
      }
      throw new UnauthorizedError('UNAUTHORIZED', 'Invalid API key');
    }

    return {
      entries: activeMatches,
      roles: new Set(activeMatches.map((m) => m.role)),
    };
  }

  function authorize(req, allowedRoles, requiredScope = null) {
    const { entries } = authenticate(req);
    const allowed = Array.isArray(allowedRoles) ? allowedRoles : [allowedRoles];

    const roleMatched = entries.filter((entry) => allowed.includes(entry.role));
    if (roleMatched.length === 0) {
      throw new ForbiddenError(
        'FORBIDDEN',
        'API key role is not authorized for this endpoint'
      );
    }

    if (requiredScope) {
      const scopeMatched = roleMatched.find((entry) => entry.scopes.has(requiredScope));
      if (!scopeMatched) {
        throw new ForbiddenError(
          'INSUFFICIENT_SCOPE',
          `API key lacks required scope '${requiredScope}'`
        );
      }
      if (SENSITIVE_SCOPES.has(requiredScope)) recordAuditEvent(db, { event_type: 'sensitive_authorize', actor_key_id: scopeMatched.key_id, subject_key_id: scopeMatched.key_id, detail: { scope: requiredScope, role: scopeMatched.role }, created_at: nowIsoFn() });
      return {
        key_id: scopeMatched.key_id, role: scopeMatched.role, expires_at: scopeMatched.expires_at ?? null,
        scopes: [...scopeMatched.scopes], ...bindingFields(scopeMatched),
      };
    }

    return {
      key_id: roleMatched[0].key_id, role: roleMatched[0].role, expires_at: roleMatched[0].expires_at ?? null,
      scopes: [...roleMatched[0].scopes], ...bindingFields(roleMatched[0]),
    };
  }

  return {
    get configuredKeyCount() {
      return stmtListAllRows.all().filter((r) => r.revoked_at === null).length;
    },
    authenticate,
    authorize,
    createKey,
    listKeys,
    revokeKey,
    listAuditEvents: (limit) => listAuditEvents(db, limit),
  };
}

module.exports = {
  VALID_ROLES,
  VALID_SCOPES,
  DEFAULT_ROLE_SCOPES,
  createAuthenticator,
  extractApiKey,
  hashApiKey,
  parseEmbeddedKeyId,
  parseKeyList,
  verifyApiKeyDigest,
  assertBoundParty, assertBoundCommitment, assertBoundReceiptBundle, assertPartyScopedOnly,
};
