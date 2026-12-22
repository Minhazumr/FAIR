'use strict';

// ResolverService core: construction, clock guard, per-commitment locks and
// shared guards. State transitions live in feature files (400-line cap):
// commitment-lifecycle.js (T0/T1/T2), proximity-proof.js (T4),
// resolve-commitment.js (T3/T5-T9), commitment-record.js (record mapping).
// Public API and behavior unchanged.

const crypto = require('node:crypto');
const {
  ForbiddenError,
  NotFoundError,
  ServiceUnavailableError,
  UnprocessableError,
  BadRequestError,
} = require('../common/errors');
const { createClockGuard } = require('../../../recorder/src/clock-guard');
const { createBleChallengeAdapter } = require('./ble-challenge-adapter');
const {
  rowToCommitmentRecord,
  sanitizeCommitmentRecord,
} = require('./commitment-record');
const { createCommitment, dropAnchor, cancelCommitment } = require('./commitment-lifecycle');
const { submitProximityProof } = require('./proximity-proof');
const { resolveCommitment } = require('./resolve-commitment');

class ResolverService {
  /**
   * @param {import('node:sqlite').DatabaseSync} db
   * @param {import('../engine').EngineService} engine
   * @param {object} recorderClient
   * @param {{
   *   testClockOverride?: boolean,
   *   pinTimestampSkewSeconds?: number,
   *   anchorMeetingRadiusMeters?: number,
   *   bleChallengeSecret?: string|Buffer,
   *   bleChallengeAdapter?: { issueChallenge: Function, verifyToken: Function }
   * }} [options]
   */
  constructor(db, engine, recorderClient, options = {}) {
    this.db = db;
    this.engine = engine;
    this.recorderClient = recorderClient;
    this.testClockOverride = options.testClockOverride === true;
    this.pinTimestampSkewSeconds = options.pinTimestampSkewSeconds ?? 300;
    if (
      typeof this.pinTimestampSkewSeconds !== 'number' ||
      !Number.isFinite(this.pinTimestampSkewSeconds) ||
      this.pinTimestampSkewSeconds < 0
    ) {
      throw new TypeError('pinTimestampSkewSeconds must be a non-negative finite number');
    }
    this.anchorMeetingRadiusMeters = options.anchorMeetingRadiusMeters;
    this.bleChallengeAdapter =
      options.bleChallengeAdapter ||
      createBleChallengeAdapter({ secret: options.bleChallengeSecret });

    let initialHighWaterMs = null;
    if (!this.testClockOverride) {
      const maxRow = this.db.prepare('SELECT MAX(updated_at) AS max_ts FROM commitments').get();
      if (maxRow && maxRow.max_ts) {
        const parsed = Date.parse(maxRow.max_ts);
        if (Number.isFinite(parsed)) {
          initialHighWaterMs = parsed;
        }
      }
    }
    this.clockGuard =
      options.clockGuard ||
      createClockGuard({
        wallNowMs: options.wallNowMs,
        monotonicNowNs: options.monotonicNowNs,
        maxBackwardJumpMs: options.clockMaxBackwardJumpMs,
        maxClockSkewMs: options.clockMaxSkewMs,
        enforceDrift: options.enforceClockDrift,
        initialHighWaterMs,
        onViolation: ({ errorCode, message, details }) =>
          new ServiceUnavailableError(errorCode, message, details),
      });

    this._commitmentLocks = new Map();
  }

  /**
   * Serialize async state transitions per commitment_id to prevent TOCTOU races.
   * @param {string} commitmentId
   * @param {Function} fn
   */
  async _withCommitmentLock(commitmentId, fn) {
    const prev = this._commitmentLocks.get(commitmentId) || Promise.resolve();
    let release;
    const next = new Promise((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => next, () => next);
    this._commitmentLocks.set(commitmentId, tail);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this._commitmentLocks.get(commitmentId) === tail) {
        this._commitmentLocks.delete(commitmentId);
      }
    }
  }

  _resolveClock(requestedEvaluatedAt, minIso = null, context = 'resolver') {
    if (this.testClockOverride && requestedEvaluatedAt !== undefined) {
      return requestedEvaluatedAt;
    }
    if (this.testClockOverride) {
      return new Date().toISOString();
    }
    return this.clockGuard.nowIso({ minIso, context });
  }

  _getCommitmentRowOrThrow(commitmentId) {
    const row = this.db
      .prepare('SELECT * FROM commitments WHERE commitment_id = ?')
      .get(commitmentId);
    if (!row) {
      throw new NotFoundError('COMMITMENT_NOT_FOUND', `Commitment '${commitmentId}' not found`);
    }
    return row;
  }

  _getInternalCommitment(commitmentId) {
    return rowToCommitmentRecord(this._getCommitmentRowOrThrow(commitmentId));
  }

  _assertPinTimestampInWindow(pin, evaluatedAt, pinName) {
    const pinMs = Date.parse(pin.timestamp);
    const evalMs = Date.parse(evaluatedAt);
    const skewMs = Math.abs(evalMs - pinMs);
    if (skewMs > this.pinTimestampSkewSeconds * 1000) {
      throw new UnprocessableError(
        'PIN_TIMESTAMP_OUT_OF_WINDOW',
        `${pinName}.timestamp (${pin.timestamp}) is outside allowed skew window of ${this.pinTimestampSkewSeconds}s from ${evaluatedAt}`,
        {
          pin: pinName,
          pin_timestamp: pin.timestamp,
          evaluated_at: evaluatedAt,
          skew_seconds: Number((skewMs / 1000).toFixed(3)),
          max_skew_seconds: this.pinTimestampSkewSeconds,
        }
      );
    }
  }

  _assertPinAccuracy(pin, ruleSnapshot, pinName) {
    const configuredMax = ruleSnapshot.vertical_params?.max_accuracy_meters;
    if (
      configuredMax !== undefined &&
      (typeof configuredMax !== 'number' || !Number.isFinite(configuredMax) || configuredMax <= 0)
    ) {
      throw new BadRequestError('INVALID_FIELD', 'vertical_params.max_accuracy_meters must be a positive finite number');
    }
    const maxAccuracy = configuredMax ?? ruleSnapshot.proximity_threshold_meters;
    if (
      typeof pin.accuracy_meters !== 'number' ||
      !Number.isFinite(pin.accuracy_meters) ||
      pin.accuracy_meters > maxAccuracy
    ) {
      throw new UnprocessableError(
        'ACCURACY_CEILING_EXCEEDED',
        `${pinName}.accuracy_meters (${pin.accuracy_meters}) exceeds ceiling ${maxAccuracy}m`,
        {
          pin: pinName,
          accuracy_meters: pin.accuracy_meters ?? null,
          max_accuracy_meters: maxAccuracy,
        }
      );
    }
  }

  _timingSafeStringEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') {
      return false;
    }
    const bufA = Buffer.from(a, 'utf8');
    const bufB = Buffer.from(b, 'utf8');
    if (bufA.length !== bufB.length) {
      return false;
    }
    return crypto.timingSafeEqual(bufA, bufB);
  }

  _assertPartyActor(commitment, partyId) {
    if (partyId !== commitment.party_a_id && partyId !== commitment.party_b_id) {
      throw new ForbiddenError(
        'FORBIDDEN',
        `Actor '${partyId}' is not a party to commitment '${commitment.commitment_id}'`
      );
    }
  }

  _assertPartyOrSystemActor(commitment, actorId) {
    if (
      actorId !== commitment.party_a_id &&
      actorId !== commitment.party_b_id &&
      actorId !== 'system:resolver'
    ) {
      throw new ForbiddenError(
        'FORBIDDEN',
        `Actor '${actorId}' is not authorized for commitment '${commitment.commitment_id}'`
      );
    }
  }

  // --- Delegated transitions (see feature files) ---

  async createCommitment(body) {
    return createCommitment(this, body);
  }

  /**
   * @param {string} commitmentId
   * @returns {object}
   */
  getCommitment(commitmentId) {
    return sanitizeCommitmentRecord(this._getInternalCommitment(commitmentId));
  }

  async dropAnchor(commitmentId, body) {
    return dropAnchor(this, commitmentId, body);
  }

  async cancelCommitment(commitmentId, body) {
    return cancelCommitment(this, commitmentId, body);
  }

  async submitProximityProof(commitmentId, body) {
    return submitProximityProof(this, commitmentId, body);
  }

  async resolveCommitment(commitmentId, body) {
    return resolveCommitment(this, commitmentId, body);
  }
}

module.exports = {
  ResolverService,
  rowToCommitmentRecord,
  sanitizeCommitmentRecord,
};
