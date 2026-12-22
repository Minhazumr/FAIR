'use strict';

const crypto = require('node:crypto');

const GENESIS_PREV_HASH = 'sha256:' + '0'.repeat(64);

// Bound recursion so attacker-controlled nesting (e.g. a recorder payload)
// fails as a clean TypeError instead of a stack-overflow RangeError.
const MAX_CANONICAL_DEPTH = 512;

function assertWellFormedString(value) {
  // RFC 8785 input must be valid Unicode; JSON.parse can still produce lone
  // surrogates ("\ud800"), which other JCS implementations reject, so a hash
  // over them would not verify cross-implementation.
  if (!value.isWellFormed()) {
    throw new TypeError('RFC 8785 canonical JSON does not allow lone surrogates');
  }
}

/**
 * Serialize a JSON-compatible value into RFC 8785 (JCS) canonical JSON.
 * Object keys are sorted lexicographically by UTF-16 code units,
 * undefined object properties are omitted, and no insignificant whitespace is emitted.
 * Only plain objects (or null-prototype objects) are accepted: non-plain
 * objects such as Date/Map/Buffer previously collapsed to "{}" or index
 * objects, so the hashed form diverged from the JSON.stringify form that
 * gets stored and later re-hashed during chain verification.
 */
function canonicalizeJson(value, depth = 0, seen = new Set()) {
  if (value === null) {
    return 'null';
  }
  const t = typeof value;
  if (t === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError('RFC 8785 canonical JSON does not allow non-finite numbers');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'string') {
    assertWellFormedString(value);
    return JSON.stringify(value);
  }
  if (t === 'undefined' || t === 'function' || t === 'symbol' || t === 'bigint') {
    throw new TypeError(`Unsupported value type in canonical JSON: ${t}`);
  }
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new TypeError(`Canonical JSON nesting exceeds maximum depth of ${MAX_CANONICAL_DEPTH}`);
  }
  if (seen.has(value)) {
    throw new TypeError('Canonical JSON does not allow circular structures');
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      // Reject custom properties on arrays: they would be silently dropped,
      // colliding e.g. [1] and Object.assign([1], { x: 2 }).
      for (const key of Object.keys(value)) {
        const index = Number(key);
        if (!Number.isInteger(index) || index < 0 || index >= value.length || String(index) !== key) {
          throw new TypeError('Canonical JSON does not allow custom properties on arrays');
        }
      }
      const items = new Array(value.length);
      for (let i = 0; i < value.length; i += 1) {
        const item = value[i];
        items[i] = item === undefined || typeof item === 'function' || typeof item === 'symbol'
          ? 'null'
          : canonicalizeJson(item, depth + 1, seen);
      }
      return `[${items.join(',')}]`;
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new TypeError('Canonical JSON only allows plain objects');
    }
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      assertWellFormedString(k);
      const v = value[k];
      if (v === undefined || typeof v === 'function' || typeof v === 'symbol') {
        continue;
      }
      parts.push(`${JSON.stringify(k)}:${canonicalizeJson(v, depth + 1, seen)}`);
    }
    return `{${parts.join(',')}}`;
  } finally {
    // Shared (non-circular) references are legitimate JSON DAGs.
    seen.delete(value);
  }
}

/**
 * Compute raw 32-byte SHA-256 digest of a Buffer or UTF-8 string.
 */
function sha256Bytes(input) {
  return crypto.createHash('sha256').update(input).digest();
}

/**
 * Compute 'sha256:<64-hex>' digest of a Buffer or UTF-8 string.
 */
function sha256Prefixed(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  return `sha256:${sha256Bytes(buf).toString('hex')}`;
}

/**
 * Extract the 32 raw bytes from a 'sha256:<64-hex>' string.
 */
function parseSha256Prefixed(hashStr) {
  if (typeof hashStr !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(hashStr)) {
    throw new TypeError(`Invalid sha256 hash format: ${String(hashStr)}`);
  }
  return Buffer.from(hashStr.slice(7), 'hex');
}

module.exports = {
  GENESIS_PREV_HASH,
  canonicalizeJson,
  sha256Bytes,
  sha256Prefixed,
  parseSha256Prefixed,
};
