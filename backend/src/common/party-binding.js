'use strict';

// FAIR key->party binding, first slice (Chats row1332, promotion step 2
// from the (d) parity packet). An api_keys row may carry a nullable
// party_id: a bound key can only act for that party on commitment,
// party and receipt reads+writes. Unbound (legacy) keys keep their
// previous behaviour and are flagged party_binding:'legacy_unbound'
// in key metadata until rotated to a bound key; that flag is the
// migration signal, not a silent default.

const { BadRequestError, ForbiddenError } = require('./errors');

// Same shape as validation PATTERNS.party_id.
const PARTY_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9:._-]{7,127}$/;

function validatePartyBinding(partyId) {
  if (partyId === undefined || partyId === null) return null;
  if (typeof partyId !== 'string' || !PARTY_ID_RE.test(partyId)) {
    throw new BadRequestError('INVALID_FIELD', 'party_id must be a valid party identifier or null');
  }
  return partyId;
}

// Existing databases predate the column; add it in place. New tables
// get it from the DDL in auth.js/db.js. Idempotent.
function ensurePartyIdColumn(db) {
  const cols = db.prepare('PRAGMA table_info(api_keys)').all();
  if (cols.length > 0 && !cols.some((c) => c.name === 'party_id')) {
    db.exec('ALTER TABLE api_keys ADD COLUMN party_id TEXT');
  }
}

function bindingFields(row) {
  const partyId = row && row.party_id ? row.party_id : null;
  return { party_id: partyId, party_binding: partyId ? 'bound' : 'legacy_unbound' };
}

// Bound identity must be one of the candidate parties. No candidate
// strings (malformed body) defers to downstream validation, which
// rejects before any write; unbound identity always passes (legacy).
function assertBoundParty(identity, ...candidates) {
  const bound = identity && identity.party_id ? identity.party_id : null;
  if (!bound) return;
  const parties = candidates.filter((c) => typeof c === 'string' && c.length > 0);
  if (parties.length === 0) return;
  if (!parties.includes(bound)) {
    throw new ForbiddenError(
      'PARTY_BINDING_MISMATCH',
      `API key is bound to party '${bound}' and cannot act for another party`
    );
  }
}

function assertBoundCommitment(identity, commitment) {
  if (!commitment) return;
  assertBoundParty(identity, commitment.party_a_id, commitment.party_b_id);
}

function assertBoundReceiptBundle(identity, bundle) {
  if (!bundle) return;
  assertBoundParty(
    identity,
    bundle.party_a_receipt && bundle.party_a_receipt.party_id,
    bundle.party_b_receipt && bundle.party_b_receipt.party_id
  );
}

// Global routes (engine rules, key lifecycle, recorder batches) act
// for every party at once, so a bound key must not use them at all:
// otherwise a bound admin could mint an unbound key and escape.
function assertPartyScopedOnly(identity, routeLabel) {
  if (identity && identity.party_id) {
    throw new ForbiddenError(
      'PARTY_BINDING_MISMATCH',
      `API key bound to party '${identity.party_id}' cannot use global route ${routeLabel}`
    );
  }
  return identity;
}

module.exports = {
  PARTY_ID_RE,
  validatePartyBinding,
  ensurePartyIdColumn,
  bindingFields,
  assertBoundParty,
  assertBoundCommitment,
  assertBoundReceiptBundle,
  assertPartyScopedOnly,
};
