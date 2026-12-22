'use strict';

// T4 proximity-proof transition, split from resolver/index.js
// (400-line cap). Body moved verbatim; `this` is now the `service` param.

const {
  ConflictError,
  ForbiddenError,
  UnprocessableError,
  BadRequestError,
} = require('../common/errors');
const { haversineMeters, verifyWifiSubnetMatch } = require('../common/geo');
const { validateProximityProofRequest } = require('../common/validation');
const { maxIso, getCommitmentClockFloorIso } = require('./commitment-record');

/**
 * @param {object} service ResolverService core (state, locks, guards)
 * T4: Verify second-arrival proximity proof (ANCHOR_DROPPED -> PROXIMITY_VERIFIED).
 * @param {string} commitmentId
 * @param {object} body
 */
async function submitProximityProof(service, commitmentId, body) {
  validateProximityProofRequest(body);
  if (body.commitment_id !== commitmentId) {
    throw new BadRequestError(
      'COMMITMENT_ID_MISMATCH',
      `Payload commitment_id '${body.commitment_id}' does not match path '${commitmentId}'`
    );
  }

  return service._withCommitmentLock(commitmentId, async () => {
    const commitment = service._getInternalCommitment(commitmentId);
    service._assertPartyActor(commitment, body.party_id);

    if (commitment.state !== 'ANCHOR_DROPPED') {
      throw new ConflictError(
        'INVALID_STATE_TRANSITION',
        `Cannot submit proximity proof when commitment is in state '${commitment.state}'`,
        { current_state: commitment.state, expected_state: 'ANCHOR_DROPPED' }
      );
    }

    if (body.party_id === commitment.first_arrival_party_id) {
      throw new ForbiddenError(
        'FORBIDDEN',
        'Proximity proof must be submitted by the second arrival (party_id != first_arrival_party_id)'
      );
    }

    const evaluatedAt = service._resolveClock(
      body.evaluated_at,
      getCommitmentClockFloorIso(commitment),
      'resolver.submitProximityProof'
    );
    const windowEnd = maxIso(commitment.expires_at, commitment.presence_deadline_at);
    if (Date.parse(evaluatedAt) > Date.parse(windowEnd)) {
      throw new ConflictError(
        'INVALID_STATE_TRANSITION',
        'Verification window has elapsed; resolve commitment instead',
        { evaluated_at: evaluatedAt, window_end: windowEnd }
      );
    }

    service._assertPinTimestampInWindow(body.verifier_pin, evaluatedAt, 'verifier_pin');
    service._assertPinAccuracy(body.anchor_pin, commitment.rule_snapshot, 'anchor_pin');
    service._assertPinAccuracy(body.verifier_pin, commitment.rule_snapshot, 'verifier_pin');

    if (!service._timingSafeStringEqual(body.qr_nonce, commitment.ephemeral_qr_nonce)) {
      throw new UnprocessableError(
        'INVALID_QR_NONCE',
        'Provided qr_nonce does not match commitment ephemeral_qr_nonce'
      );
    }

    if (
      Math.abs(body.anchor_pin.lat - commitment.anchor_pin.lat) > 1e-6 ||
      Math.abs(body.anchor_pin.lon - commitment.anchor_pin.lon) > 1e-6 ||
      body.anchor_pin.timestamp !== commitment.anchor_pin.timestamp
    ) {
      throw new UnprocessableError(
        'ANCHOR_PIN_MISMATCH',
        'Submitted anchor_pin does not match committed anchor_pin'
      );
    }

    if (body.proof_method === 'ble_qr') {
      const bleResult = await service.bleChallengeAdapter.verifyToken({
        commitment_id: commitmentId,
        qr_nonce: commitment.ephemeral_qr_nonce,
        party_a_id: commitment.party_a_id,
        party_b_id: commitment.party_b_id,
        token: body.ble_handshake_token,
      });
      const bleValid =
        typeof bleResult === 'boolean' ? bleResult : Boolean(bleResult && bleResult.valid);
      if (!bleValid) {
        throw new UnprocessableError(
          'INVALID_BLE_HANDSHAKE_TOKEN',
          'Provided ble_handshake_token is invalid or unbound to this commitment'
        );
      }
    } else if (body.proof_method === 'wifi_fallback') {
      const wifiCheck = verifyWifiSubnetMatch(body.wifi_ip_match);
      if (!wifiCheck.ok) {
        throw new UnprocessableError('WIFI_SUBNET_MISMATCH', wifiCheck.reason);
      }
    }

    // Server-side WGS-84 Haversine distance (R = 6,371,000 m) against stored anchor_pin
    const distanceMeters = haversineMeters(commitment.anchor_pin, body.verifier_pin);
    const threshold = commitment.rule_snapshot.proximity_threshold_meters;
    if (distanceMeters > threshold) {
      throw new UnprocessableError(
        'PROXIMITY_THRESHOLD_EXCEEDED',
        `Computed Haversine distance ${distanceMeters.toFixed(2)}m exceeds threshold ${threshold}m`,
        {
          distance_meters: Number(distanceMeters.toFixed(3)),
          proximity_threshold_meters: threshold,
        }
      );
    }

    const { event, receipts } = await service.recorderClient.appendEvent({
      commitment_id: commitmentId,
      event_type: 'PROXIMITY_VERIFIED',
      actor_id: body.party_id,
      party_a_id: commitment.party_a_id,
      party_b_id: commitment.party_b_id,
      party_a_pub_key: commitment.party_a_pub_key,
      party_b_pub_key: commitment.party_b_pub_key,
      rule_version: commitment.rule_version,
      payload: {
        from_state: 'ANCHOR_DROPPED',
        to_state: 'PROXIMITY_VERIFIED',
        vertical: commitment.vertical,
        vertical_outcome: null,
        distance_meters: Number(distanceMeters.toFixed(3)),
        proof_method: body.proof_method,
      },
      occurred_at: evaluatedAt,
    });

    const updateRes = service.db
      .prepare(`
        UPDATE commitments
        SET state = 'PROXIMITY_VERIFIED',
            proximity_verified_at = ?,
            updated_at = ?
        WHERE commitment_id = ? AND state = 'ANCHOR_DROPPED'
      `)
      .run(evaluatedAt, evaluatedAt, commitmentId);
    if (updateRes.changes !== 1) {
      throw new ConflictError(
        'INVALID_STATE_TRANSITION',
        'Commitment state changed concurrently before proximity verification could complete'
      );
    }

    return {
      commitment: service.getCommitment(commitmentId),
      event,
      receipts,
      scoring_stub: null,
    };
  });
}

module.exports = { submitProximityProof };
