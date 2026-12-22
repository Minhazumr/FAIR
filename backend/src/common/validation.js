'use strict';

const { BadRequestError } = require('./errors');

const VERTICALS = Object.freeze(['textbook_exchange', 'equipment_loan', 'tutor_booking']);

const COMMITMENT_STATES = Object.freeze([
  'CREATED',
  'ANCHOR_DROPPED',
  'PROXIMITY_VERIFIED',
  'COMPLETED',
  'CANCELLED_PRE_ARRIVAL',
  'EXPIRED',
  'ABANDONED_EARLY',
  'PRESENCE_TIMER_EXPIRED',
  'NO_SHOW_ZONE_A',
  'NO_SHOW_ZONE_B_SAFETY_TAX',
]);

const TERMINAL_STATES = new Set([
  'COMPLETED',
  'CANCELLED_PRE_ARRIVAL',
  'EXPIRED',
  'ABANDONED_EARLY',
  'PRESENCE_TIMER_EXPIRED',
  'NO_SHOW_ZONE_A',
  'NO_SHOW_ZONE_B_SAFETY_TAX',
]);

const RECORDER_EVENT_TYPES = Object.freeze([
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

const VERTICAL_OUTCOMES = Object.freeze({
  textbook_exchange: 'TEXTBOOK_EXCHANGED',
  equipment_loan: 'EQUIPMENT_LOAN_FULFILLED',
  tutor_booking: 'TUTOR_SESSION_COMPLETED',
});

const PATTERNS = {
  rule_id: /^[a-z0-9][a-z0-9_.-]{2,63}$/,
  rule_version_tag: /^[0-9]+\.[0-9]+\.[0-9]+$/,
  sha256: /^sha256:[0-9a-f]{64}$/,
  commitment_id: /^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$/,
  event_id: /^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$/,
  party_id: /^[a-zA-Z0-9][a-zA-Z0-9:._-]{7,127}$/,
  actor_id: /^([a-zA-Z0-9][a-zA-Z0-9:._-]{7,127}|system:resolver)$/,
  pub_key: /^[0-9a-f]{64}$/,
  signature: /^[0-9a-f]{128}$/,
  iso_datetime: /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/,
};

function isPlainObject(val) {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function assertPlainObject(val, fieldName = 'body') {
  if (!isPlainObject(val)) {
    throw new BadRequestError('INVALID_PAYLOAD', `${fieldName} must be a JSON object`);
  }
}

function assertNoUnknownKeys(obj, allowedKeys, context) {
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.has(key)) {
      throw new BadRequestError('UNKNOWN_FIELD', `Unexpected field '${key}' in ${context}`);
    }
  }
}

function assertStringPattern(val, pattern, fieldName) {
  if (typeof val !== 'string' || !pattern.test(val)) {
    throw new BadRequestError('INVALID_FIELD', `Invalid ${fieldName}`);
  }
}

function assertIsoDateTime(val, fieldName) {
  if (typeof val !== 'string' || !PATTERNS.iso_datetime.test(val) || Number.isNaN(Date.parse(val))) {
    throw new BadRequestError('INVALID_TIMESTAMP', `${fieldName} must be a valid ISO-8601 date-time string`);
  }
  return Date.parse(val);
}

function assertIntInRange(val, min, max, fieldName) {
  if (!Number.isInteger(val) || val < min || val > max) {
    throw new BadRequestError(
      'INVALID_FIELD',
      `${fieldName} must be an integer between ${min} and ${max}`
    );
  }
}

function assertNumberInRange(val, min, max, fieldName) {
  if (typeof val !== 'number' || !Number.isFinite(val) || val < min || val > max) {
    throw new BadRequestError(
      'INVALID_FIELD',
      `${fieldName} must be a finite number between ${min} and ${max}`
    );
  }
}

function validateGeoPin(pin, fieldName) {
  assertPlainObject(pin, fieldName);
  assertNoUnknownKeys(pin, new Set(['lat', 'lon', 'timestamp', 'accuracy_meters']), fieldName);
  assertNumberInRange(pin.lat, -90, 90, `${fieldName}.lat`);
  assertNumberInRange(pin.lon, -180, 180, `${fieldName}.lon`);
  assertIsoDateTime(pin.timestamp, `${fieldName}.timestamp`);
  if (pin.accuracy_meters !== undefined) {
    assertNumberInRange(pin.accuracy_meters, 0, 10000, `${fieldName}.accuracy_meters`);
  }
}

function validateRuleParameters(body) {
  assertPlainObject(body, 'RuleParameters');
  const allowed = new Set([
    'rule_id',
    'vertical',
    'rule_version_tag',
    'proximity_threshold_meters',
    'zone_a_min_meters',
    'presence_timer_seconds',
    'arrival_window_seconds',
    'vertical_params',
  ]);
  assertNoUnknownKeys(body, allowed, 'RuleParameters');

  assertStringPattern(body.rule_id, PATTERNS.rule_id, 'rule_id');
  if (!VERTICALS.includes(body.vertical)) {
    throw new BadRequestError('INVALID_VERTICAL', `vertical must be one of: ${VERTICALS.join(', ')}`);
  }
  assertStringPattern(body.rule_version_tag, PATTERNS.rule_version_tag, 'rule_version_tag');
  assertIntInRange(body.proximity_threshold_meters, 1, 5000, 'proximity_threshold_meters');
  assertIntInRange(body.zone_a_min_meters, 2, 100000, 'zone_a_min_meters');
  if (body.zone_a_min_meters <= body.proximity_threshold_meters) {
    throw new BadRequestError(
      'INVALID_RULE_THRESHOLDS',
      'zone_a_min_meters must be strictly greater than proximity_threshold_meters'
    );
  }
  assertIntInRange(body.presence_timer_seconds, 30, 86400, 'presence_timer_seconds');
  assertIntInRange(body.arrival_window_seconds, 60, 86400, 'arrival_window_seconds');

  const params = {
    rule_id: body.rule_id,
    vertical: body.vertical,
    rule_version_tag: body.rule_version_tag,
    proximity_threshold_meters: body.proximity_threshold_meters,
    zone_a_min_meters: body.zone_a_min_meters,
    presence_timer_seconds: body.presence_timer_seconds,
    arrival_window_seconds: body.arrival_window_seconds,
  };

  if (body.vertical_params !== undefined) {
    assertPlainObject(body.vertical_params, 'vertical_params');
    for (const [k, v] of Object.entries(body.vertical_params)) {
      const valid = typeof v === 'string' || typeof v === 'boolean' || Number.isInteger(v);
      if (!valid) {
        throw new BadRequestError(
          'INVALID_FIELD',
          `vertical_params.${k} must be string, integer, or boolean`
        );
      }
    }
    params.vertical_params = { ...body.vertical_params };
  }

  return params;
}

function validateCommitmentCreateRequest(body) {
  assertPlainObject(body, 'CommitmentCreateRequest');
  const allowed = new Set([
    'commitment_id',
    'party_a_id',
    'party_b_id',
    'party_a_pub_key',
    'party_b_pub_key',
    'vertical',
    'rule_id',
    'rule_version_tag',
    'expected_rule_version',
    'scheduled_at',
    'meeting_point_hint',
    'metadata',
  ]);
  assertNoUnknownKeys(body, allowed, 'CommitmentCreateRequest');

  if (body.commitment_id !== undefined) {
    assertStringPattern(body.commitment_id, PATTERNS.commitment_id, 'commitment_id');
  }
  assertStringPattern(body.party_a_id, PATTERNS.party_id, 'party_a_id');
  assertStringPattern(body.party_b_id, PATTERNS.party_id, 'party_b_id');
  if (body.party_a_id === body.party_b_id) {
    throw new BadRequestError('SAME_PARTY_NOT_ALLOWED', 'party_a_id and party_b_id must differ');
  }
  assertStringPattern(body.party_a_pub_key, PATTERNS.pub_key, 'party_a_pub_key');
  assertStringPattern(body.party_b_pub_key, PATTERNS.pub_key, 'party_b_pub_key');
  if (!VERTICALS.includes(body.vertical)) {
    throw new BadRequestError('INVALID_VERTICAL', `vertical must be one of: ${VERTICALS.join(', ')}`);
  }
  assertStringPattern(body.rule_id, PATTERNS.rule_id, 'rule_id');
  assertStringPattern(body.rule_version_tag, PATTERNS.rule_version_tag, 'rule_version_tag');
  if (body.expected_rule_version !== undefined) {
    assertStringPattern(body.expected_rule_version, PATTERNS.sha256, 'expected_rule_version');
  }
  assertIsoDateTime(body.scheduled_at, 'scheduled_at');

  if (body.meeting_point_hint !== undefined && body.meeting_point_hint !== null) {
    assertPlainObject(body.meeting_point_hint, 'meeting_point_hint');
    assertNoUnknownKeys(body.meeting_point_hint, new Set(['lat', 'lon', 'label']), 'meeting_point_hint');
    assertNumberInRange(body.meeting_point_hint.lat, -90, 90, 'meeting_point_hint.lat');
    assertNumberInRange(body.meeting_point_hint.lon, -180, 180, 'meeting_point_hint.lon');
    if (body.meeting_point_hint.label !== undefined) {
      if (typeof body.meeting_point_hint.label !== 'string' || body.meeting_point_hint.label.length > 128) {
        throw new BadRequestError('INVALID_FIELD', 'meeting_point_hint.label must be a string <= 128 chars');
      }
    }
  }

  if (body.metadata !== undefined) {
    assertPlainObject(body.metadata, 'metadata');
    for (const [k, v] of Object.entries(body.metadata)) {
      const valid = v === null || typeof v === 'string' || typeof v === 'boolean' || Number.isInteger(v);
      if (!valid) {
        throw new BadRequestError(
          'INVALID_FIELD',
          `metadata.${k} must be string, integer, boolean, or null`
        );
      }
    }
  }
}

function validateAnchorDropRequest(body) {
  assertPlainObject(body, 'AnchorDropRequest');
  assertNoUnknownKeys(body, new Set(['party_id', 'anchor_pin', 'evaluated_at']), 'AnchorDropRequest');
  assertStringPattern(body.party_id, PATTERNS.party_id, 'party_id');
  validateGeoPin(body.anchor_pin, 'anchor_pin');
  if (body.evaluated_at !== undefined) {
    assertIsoDateTime(body.evaluated_at, 'evaluated_at');
  }
}

function validateCancelRequest(body) {
  assertPlainObject(body, 'CancelRequest');
  assertNoUnknownKeys(body, new Set(['party_id', 'reason', 'evaluated_at']), 'CancelRequest');
  assertStringPattern(body.party_id, PATTERNS.party_id, 'party_id');
  if (body.reason !== undefined && typeof body.reason !== 'string') {
    throw new BadRequestError('INVALID_FIELD', 'reason must be a string');
  }
  if (body.evaluated_at !== undefined) {
    assertIsoDateTime(body.evaluated_at, 'evaluated_at');
  }
}

function validateProximityProofRequest(body) {
  assertPlainObject(body, 'ProximityProof');
  const allowed = new Set([
    'schema_version',
    'commitment_id',
    'party_id',
    'proof_method',
    'anchor_pin',
    'verifier_pin',
    'ble_handshake_token',
    'qr_nonce',
    'wifi_ip_match',
    'evaluated_at',
  ]);
  assertNoUnknownKeys(body, allowed, 'ProximityProof');

  if (body.schema_version !== '1.0.0') {
    throw new BadRequestError('INVALID_SCHEMA_VERSION', 'schema_version must be "1.0.0"');
  }
  assertStringPattern(body.commitment_id, PATTERNS.commitment_id, 'commitment_id');
  assertStringPattern(body.party_id, PATTERNS.party_id, 'party_id');
  if (body.proof_method !== 'ble_qr' && body.proof_method !== 'wifi_fallback') {
    throw new BadRequestError('INVALID_PROOF_METHOD', 'proof_method must be "ble_qr" or "wifi_fallback"');
  }
  validateGeoPin(body.anchor_pin, 'anchor_pin');
  validateGeoPin(body.verifier_pin, 'verifier_pin');

  if (typeof body.qr_nonce !== 'string' || body.qr_nonce.length < 12 || body.qr_nonce.length > 128) {
    throw new BadRequestError('INVALID_FIELD', 'qr_nonce must be a string between 12 and 128 characters');
  }

  if (body.proof_method === 'ble_qr') {
    if (
      typeof body.ble_handshake_token !== 'string' ||
      body.ble_handshake_token.length < 16 ||
      body.ble_handshake_token.length > 256
    ) {
      throw new BadRequestError(
        'INVALID_FIELD',
        'ble_handshake_token (16..256 chars) is required when proof_method is "ble_qr"'
      );
    }
  } else if (body.ble_handshake_token !== undefined && body.ble_handshake_token !== null) {
    if (
      typeof body.ble_handshake_token !== 'string' ||
      body.ble_handshake_token.length < 16 ||
      body.ble_handshake_token.length > 256
    ) {
      throw new BadRequestError('INVALID_FIELD', 'ble_handshake_token must be null or 16..256 chars');
    }
  }

  if (body.proof_method === 'wifi_fallback') {
    if (!isPlainObject(body.wifi_ip_match)) {
      throw new BadRequestError('INVALID_FIELD', 'wifi_ip_match is required when proof_method is "wifi_fallback"');
    }
    assertNoUnknownKeys(
      body.wifi_ip_match,
      new Set(['party_a_ip', 'party_b_ip', 'subnet_cidr']),
      'wifi_ip_match'
    );
    if (
      typeof body.wifi_ip_match.party_a_ip !== 'string' ||
      body.wifi_ip_match.party_a_ip.length < 7 ||
      body.wifi_ip_match.party_a_ip.length > 45
    ) {
      throw new BadRequestError('INVALID_FIELD', 'wifi_ip_match.party_a_ip must be a valid IP string');
    }
    if (
      typeof body.wifi_ip_match.party_b_ip !== 'string' ||
      body.wifi_ip_match.party_b_ip.length < 7 ||
      body.wifi_ip_match.party_b_ip.length > 45
    ) {
      throw new BadRequestError('INVALID_FIELD', 'wifi_ip_match.party_b_ip must be a valid IP string');
    }
    if (
      body.wifi_ip_match.subnet_cidr !== undefined &&
      (typeof body.wifi_ip_match.subnet_cidr !== 'string' || body.wifi_ip_match.subnet_cidr.length > 49)
    ) {
      throw new BadRequestError('INVALID_FIELD', 'wifi_ip_match.subnet_cidr must be <= 49 chars');
    }
  } else if (body.wifi_ip_match !== undefined && body.wifi_ip_match !== null) {
    throw new BadRequestError('INVALID_FIELD', 'wifi_ip_match must be null when proof_method is "ble_qr"');
  }

  if (body.evaluated_at !== undefined) {
    assertIsoDateTime(body.evaluated_at, 'evaluated_at');
  }
}

function validateResolveRequest(body) {
  assertPlainObject(body, 'ResolveRequest');
  const allowed = new Set([
    'actor_id',
    'resolution_action',
    'first_party_present',
    'first_party_pin',
    'second_party_pin',
    'evaluated_at',
  ]);
  assertNoUnknownKeys(body, allowed, 'ResolveRequest');

  assertStringPattern(body.actor_id, PATTERNS.actor_id, 'actor_id');

  const action = body.resolution_action !== undefined ? body.resolution_action : 'check_timeout';
  if (!['complete', 'abandon_early', 'check_timeout'].includes(action)) {
    throw new BadRequestError(
      'INVALID_FIELD',
      'resolution_action must be one of: complete, abandon_early, check_timeout'
    );
  }

  const firstPartyPresent = body.first_party_present !== undefined ? body.first_party_present : true;
  if (typeof firstPartyPresent !== 'boolean') {
    throw new BadRequestError('INVALID_FIELD', 'first_party_present must be a boolean');
  }

  if (body.first_party_pin !== undefined && body.first_party_pin !== null) {
    validateGeoPin(body.first_party_pin, 'first_party_pin');
  }
  if (body.second_party_pin !== undefined && body.second_party_pin !== null) {
    validateGeoPin(body.second_party_pin, 'second_party_pin');
  }
  if (body.evaluated_at !== undefined) {
    assertIsoDateTime(body.evaluated_at, 'evaluated_at');
  }

  return {
    actor_id: body.actor_id,
    resolution_action: action,
    first_party_present: firstPartyPresent,
    first_party_pin: body.first_party_pin ?? null,
    second_party_pin: body.second_party_pin ?? null,
    evaluated_at: body.evaluated_at,
  };
}

function validateRecorderEventCreateRequest(body) {
  assertPlainObject(body, 'RecorderEventCreateRequest');
  const allowed = new Set([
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
  assertNoUnknownKeys(body, allowed, 'RecorderEventCreateRequest');

  if (body.event_id !== undefined) {
    assertStringPattern(body.event_id, PATTERNS.event_id, 'event_id');
  }
  assertStringPattern(body.commitment_id, PATTERNS.commitment_id, 'commitment_id');
  if (!RECORDER_EVENT_TYPES.includes(body.event_type)) {
    throw new BadRequestError('INVALID_EVENT_TYPE', 'Invalid event_type');
  }
  assertStringPattern(body.actor_id, PATTERNS.actor_id, 'actor_id');
  assertStringPattern(body.party_a_id, PATTERNS.party_id, 'party_a_id');
  assertStringPattern(body.party_b_id, PATTERNS.party_id, 'party_b_id');
  assertStringPattern(body.party_a_pub_key, PATTERNS.pub_key, 'party_a_pub_key');
  assertStringPattern(body.party_b_pub_key, PATTERNS.pub_key, 'party_b_pub_key');
  assertStringPattern(body.rule_version, PATTERNS.sha256, 'rule_version');
  assertPlainObject(body.payload, 'payload');
  if (typeof body.payload.to_state !== 'string') {
    throw new BadRequestError('INVALID_FIELD', 'payload.to_state must be a string');
  }
  assertIsoDateTime(body.occurred_at, 'occurred_at');
}

const ALLOWED_RECEIPT_ALG_IDS = new Set(['ed25519']);

function validatePartySignedReceipt(receipt, fieldName, expectedRole) {
  assertPlainObject(receipt, fieldName);
  const allowedKeys = new Set([
    'receipt_id',
    'party_id',
    'role',
    'alg_id',
    'payload_hash',
    'signature',
  ]);
  assertNoUnknownKeys(receipt, allowedKeys, fieldName);
  for (const field of ['receipt_id', 'party_id', 'role', 'payload_hash', 'signature']) {
    if (!(field in receipt)) {
      throw new BadRequestError('MISSING_FIELD', `Missing required field '${field}' in ${fieldName}`);
    }
  }
  assertStringPattern(receipt.receipt_id, PATTERNS.event_id, `${fieldName}.receipt_id`);
  assertStringPattern(receipt.party_id, PATTERNS.party_id, `${fieldName}.party_id`);
  if (receipt.role !== expectedRole) {
    throw new BadRequestError('INVALID_FIELD', `${fieldName}.role must be '${expectedRole}'`);
  }
  if (receipt.alg_id !== undefined && !ALLOWED_RECEIPT_ALG_IDS.has(receipt.alg_id)) {
    throw new BadRequestError('INVALID_FIELD', `${fieldName}.alg_id must be 'ed25519'`);
  }
  assertStringPattern(receipt.payload_hash, PATTERNS.sha256, `${fieldName}.payload_hash`);
  assertStringPattern(receipt.signature, PATTERNS.signature, `${fieldName}.signature`);
}

function validateReceiptProofBundle(body) {
  assertPlainObject(body, 'ReceiptProofBundle');
  const required = [
    'schema_version',
    'event_id',
    'seq',
    'commitment_id',
    'event_type',
    'event_hash',
    'issued_at',
    'recorder_pub_key',
    'party_a_receipt',
    'party_b_receipt',
    'merkle_proof',
    'ots_anchor',
  ];
  assertNoUnknownKeys(body, new Set(required), 'ReceiptProofBundle');
  for (const field of required) {
    if (!(field in body)) {
      throw new BadRequestError('MISSING_FIELD', `Missing required field '${field}' in ReceiptProofBundle`);
    }
  }
  if (body.schema_version !== '1.0.0') {
    throw new BadRequestError('INVALID_SCHEMA_VERSION', 'schema_version must be "1.0.0"');
  }
  assertStringPattern(body.event_id, PATTERNS.event_id, 'event_id');
  assertIntInRange(body.seq, 1, Number.MAX_SAFE_INTEGER, 'seq');
  assertStringPattern(body.commitment_id, PATTERNS.commitment_id, 'commitment_id');
  if (!RECORDER_EVENT_TYPES.includes(body.event_type)) {
    throw new BadRequestError('INVALID_EVENT_TYPE', 'Invalid event_type');
  }
  assertStringPattern(body.event_hash, PATTERNS.sha256, 'event_hash');
  assertIsoDateTime(body.issued_at, 'issued_at');
  assertStringPattern(body.recorder_pub_key, PATTERNS.pub_key, 'recorder_pub_key');
  validatePartySignedReceipt(body.party_a_receipt, 'party_a_receipt', 'party_a');
  validatePartySignedReceipt(body.party_b_receipt, 'party_b_receipt', 'party_b');
}

module.exports = {
  VERTICALS,
  COMMITMENT_STATES,
  TERMINAL_STATES,
  RECORDER_EVENT_TYPES,
  VERTICAL_OUTCOMES,
  PATTERNS,
  isPlainObject,
  assertPlainObject,
  assertNoUnknownKeys,
  assertIsoDateTime,
  validateRuleParameters,
  validateCommitmentCreateRequest,
  validateAnchorDropRequest,
  validateCancelRequest,
  validateProximityProofRequest,
  validateResolveRequest,
  validateRecorderEventCreateRequest,
  validateReceiptProofBundle,
};
