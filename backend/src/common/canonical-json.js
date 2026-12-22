'use strict';

const {
  canonicalizeJson,
  sha256Bytes,
  sha256Prefixed,
} = require('../../../recorder/src/canonical');

/**
 * Compute lowercase hex SHA-256 digest of a UTF-8 string or Buffer.
 * @param {string|Buffer} input
 * @returns {string}
 */
function sha256Hex(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  return sha256Bytes(buf).toString('hex');
}

/**
 * Compute "sha256:<hex>" digest over RFC 8785 canonical JSON of a value.
 * @param {unknown} value
 * @returns {string}
 */
function hashCanonicalJson(value) {
  return sha256Prefixed(canonicalizeJson(value));
}

module.exports = {
  canonicalize: canonicalizeJson,
  sha256Hex,
  hashCanonicalJson,
};
