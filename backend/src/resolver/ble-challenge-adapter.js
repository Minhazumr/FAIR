'use strict';

const crypto = require('node:crypto');
const { canonicalize } = require('../common/canonical-json');

const BLE_CHALLENGE_PREFIX = 'ble_ch_';

/**
 * Create a swappable HMAC-SHA256 BLE challenge/handshake adapter bound to
 * canonical { commitment_id, qr_nonce, party_a_id, party_b_id }.
 * @param {{ secret?: string|Buffer }} [options]
 */
function createBleChallengeAdapter(options = {}) {
  let secretBuf;
  if (options.secret !== undefined && options.secret !== null) {
    secretBuf = Buffer.isBuffer(options.secret)
      ? options.secret
      : Buffer.from(String(options.secret), 'utf8');
    if (secretBuf.length === 0) {
      throw new TypeError('bleChallengeSecret must not be empty');
    }
  } else {
    secretBuf = crypto.randomBytes(32);
  }

  function computeChallenge({ commitment_id, qr_nonce, party_a_id, party_b_id }) {
    const payload = canonicalize({
      commitment_id,
      qr_nonce,
      party_a_id,
      party_b_id,
    });
    const mac = crypto.createHmac('sha256', secretBuf).update(payload, 'utf8').digest('hex');
    return `${BLE_CHALLENGE_PREFIX}${mac}`;
  }

  function issueChallenge({ commitment_id, qr_nonce, party_a_id, party_b_id }) {
    return computeChallenge({ commitment_id, qr_nonce, party_a_id, party_b_id });
  }

  function verifyToken({ commitment_id, qr_nonce, party_a_id, party_b_id, token }) {
    if (typeof token !== 'string' || !/^ble_ch_[0-9a-f]{64}$/.test(token)) {
      return false;
    }
    if (typeof qr_nonce !== 'string' || qr_nonce.length === 0) {
      return false;
    }
    const expected = computeChallenge({ commitment_id, qr_nonce, party_a_id, party_b_id });
    const actualBuf = Buffer.from(token, 'utf8');
    const expectedBuf = Buffer.from(expected, 'utf8');
    if (actualBuf.length !== expectedBuf.length) {
      return false;
    }
    return crypto.timingSafeEqual(actualBuf, expectedBuf);
  }

  return {
    issueChallenge,
    verifyToken,
  };
}

module.exports = {
  BLE_CHALLENGE_PREFIX,
  createBleChallengeAdapter,
};
