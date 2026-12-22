'use strict';

const { ValidationError } = require('./errors');
const { canonicalizeJson } = require('./canonical');

const EVENT_TYPES = new Set([
  'COMMITMENT_CREATED',
  'ANCHOR_DROPPED',
  'PROXIMITY_VERIFIED',
  'COMMITMENT_COMPLETED',
  'COMMITMENT_CANCELLED_PRE_ARRIVAL',
  'COMMITMENT_EXPIRED',
  'ABANDONED_EARLY',
  'PRESENCE_TIMER_EXPIRED',
  'NO_SHOW_ZONE_A',
  'NO_SHOW_ZONE_B_SAFETY_TAX',
]);

const VERTICALS = new Set(['textbook_exchange', 'equipment_loan', 'tutor_booking']);
const PROOF_METHODS = new Set(['ble_qr', 'wifi_fallback']);

const ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$/;
const PARTY_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9:._-]{7,127}$/;
const ACTOR_ID_PATTERN = /^([a-zA-Z0-9][a-zA-Z0-9:._-]{7,127}|system:resolver)$/;
const HEX64_PATTERN = /^[0-9a-f]{64}$/;
const SHA256_PATTERN = /^sha256:[0-9a-f]{64}$/;

const ALLOWED_REQUEST_KEYS = new Set([
  'event_id',
  'commitment_id',
  'event_type',
  'actor_id',
  'party_a_id',
  'party_b_id',
  'party_a_pub_key',
  'party_b_pub_key',
  'rule_version',
  'payload',
  'occurred_at',
]);

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/**
 * Validate an ISO-8601 date-time string (RFC 3339 subset).
 */
function isValidDateTime(str) {
  if (typeof str !== 'string') {
    return false;
  }
  const isoRegex = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
  if (!isoRegex.test(str)) {
    return false;
  }
  return !Number.isNaN(Date.parse(str));
}

/**
 * Validate a RecorderEventCreateRequest against docs/schemas/recorder-event.schema.json.
 */
function validateEventCreateRequest(input) {
  if (!isPlainObject(input)) {
    throw new ValidationError('Request body must be a JSON object');
  }

  for (const key of Object.keys(input)) {
    if (!ALLOWED_REQUEST_KEYS.has(key)) {
      throw new ValidationError(`Unexpected property '${key}' in RecorderEventCreateRequest`, { field: key });
    }
  }

  const required = [
    'commitment_id',
    'event_type',
    'actor_id',
    'party_a_id',
    'party_b_id',
    'party_a_pub_key',
    'party_b_pub_key',
    'rule_version',
    'payload',
    'occurred_at',
  ];
  for (const field of required) {
    if (input[field] === undefined || input[field] === null) {
      throw new ValidationError(`Missing required field '${field}'`, { field });
    }
  }

  if (input.event_id !== undefined) {
    if (typeof input.event_id !== 'string' || !ID_PATTERN.test(input.event_id)) {
      throw new ValidationError('Invalid event_id format', { field: 'event_id' });
    }
  }
  if (typeof input.commitment_id !== 'string' || !ID_PATTERN.test(input.commitment_id)) {
    throw new ValidationError('Invalid commitment_id format', { field: 'commitment_id' });
  }
  if (typeof input.event_type !== 'string' || !EVENT_TYPES.has(input.event_type)) {
    throw new ValidationError('Invalid event_type', { field: 'event_type' });
  }
  if (typeof input.actor_id !== 'string' || !ACTOR_ID_PATTERN.test(input.actor_id)) {
    throw new ValidationError('Invalid actor_id format', { field: 'actor_id' });
  }
  if (typeof input.party_a_id !== 'string' || !PARTY_ID_PATTERN.test(input.party_a_id)) {
    throw new ValidationError('Invalid party_a_id format', { field: 'party_a_id' });
  }
  if (typeof input.party_b_id !== 'string' || !PARTY_ID_PATTERN.test(input.party_b_id)) {
    throw new ValidationError('Invalid party_b_id format', { field: 'party_b_id' });
  }
  if (typeof input.party_a_pub_key !== 'string' || !HEX64_PATTERN.test(input.party_a_pub_key)) {
    throw new ValidationError('Invalid party_a_pub_key format', { field: 'party_a_pub_key' });
  }
  if (typeof input.party_b_pub_key !== 'string' || !HEX64_PATTERN.test(input.party_b_pub_key)) {
    throw new ValidationError('Invalid party_b_pub_key format', { field: 'party_b_pub_key' });
  }
  if (typeof input.rule_version !== 'string' || !SHA256_PATTERN.test(input.rule_version)) {
    throw new ValidationError('Invalid rule_version format', { field: 'rule_version' });
  }
  if (!isValidDateTime(input.occurred_at)) {
    throw new ValidationError('Invalid occurred_at ISO-8601 date-time', { field: 'occurred_at' });
  }

  const p = input.payload;
  if (!isPlainObject(p)) {
    throw new ValidationError('payload must be an object', { field: 'payload' });
  }
  if (typeof p.to_state !== 'string' || p.to_state.length === 0) {
    throw new ValidationError('payload.to_state must be a non-empty string', { field: 'payload.to_state' });
  }
  if (p.from_state !== undefined && p.from_state !== null && typeof p.from_state !== 'string') {
    throw new ValidationError('payload.from_state must be string or null', { field: 'payload.from_state' });
  }
  if (p.vertical !== undefined && !VERTICALS.has(p.vertical)) {
    throw new ValidationError('Invalid payload.vertical', { field: 'payload.vertical' });
  }
  if (p.vertical_outcome !== undefined && p.vertical_outcome !== null && typeof p.vertical_outcome !== 'string') {
    throw new ValidationError('payload.vertical_outcome must be string or null', { field: 'payload.vertical_outcome' });
  }
  if (p.distance_meters !== undefined && p.distance_meters !== null && (typeof p.distance_meters !== 'number' || !Number.isFinite(p.distance_meters) || p.distance_meters < 0)) {
    throw new ValidationError('payload.distance_meters must be a non-negative finite number or null', { field: 'payload.distance_meters' });
  }
  if (p.proof_method !== undefined && p.proof_method !== null && !PROOF_METHODS.has(p.proof_method)) {
    throw new ValidationError('Invalid payload.proof_method', { field: 'payload.proof_method' });
  }
  if (p.reason !== undefined && p.reason !== null && typeof p.reason !== 'string') {
    throw new ValidationError('payload.reason must be string or null', { field: 'payload.reason' });
  }
  // The whole payload is hashed (RFC 8785) and stored (JSON.stringify);
  // reject anything whose hashed form would diverge from its stored form
  // or fail canonicalization (lone surrogates, non-plain objects, circular
  // or over-deep nesting, BigInt) as a 400 here instead of a 500 inside
  // the append transaction.
  try {
    canonicalizeJson(p);
  } catch (err) {
    if (err instanceof TypeError) {
      throw new ValidationError(`payload must be canonicalizable JSON: ${err.message}`, { field: 'payload' });
    }
    throw err;
  }
}

module.exports = {
  EVENT_TYPES,
  ID_PATTERN,
  PARTY_ID_PATTERN,
  ACTOR_ID_PATTERN,
  HEX64_PATTERN,
  SHA256_PATTERN,
  isPlainObject,
  isValidDateTime,
  validateEventCreateRequest,
};
