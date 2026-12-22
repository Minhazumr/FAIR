'use strict';

// T0/T1/T2 commitment lifecycle transitions, split from resolver/index.js
// (400-line cap). Bodies moved verbatim; `this` is now the `service` param.

const crypto = require('node:crypto');
const {
  ConflictError,
  UnprocessableError,
  BadRequestError,
} = require('../common/errors');
const { haversineMeters } = require('../common/geo');
const {
  validateCommitmentCreateRequest,
  validateAnchorDropRequest,
  validateCancelRequest,
} = require('../common/validation');
const { evaluateScoringStub } = require('../../scoring');
const { addSecondsIso, getCommitmentClockFloorIso } = require('./commitment-record');

/**
 * @param {object} service ResolverService core (state, locks, guards)
 * T0: Create commitment in CREATED state with pinned rule_version and frozen rule_snapshot.
 * @param {object} body
 */
async function createCommitment(service, body) {
  validateCommitmentCreateRequest(body);

  const commitmentId = body.commitment_id || `cmt_${crypto.randomBytes(12).toString('hex')}`;
  const existing = service.db
    .prepare('SELECT commitment_id FROM commitments WHERE commitment_id = ?')
    .get(commitmentId);
  if (existing) {
    throw new ConflictError(
      'COMMITMENT_ALREADY_EXISTS',
      `Commitment '${commitmentId}' already exists`
    );
  }

  const { rule_version: ruleVersion, rule_snapshot: ruleSnapshot } =
    service.engine.resolveAndPinRule({
      vertical: body.vertical,
      rule_id: body.rule_id,
      rule_version_tag: body.rule_version_tag,
      expected_rule_version: body.expected_rule_version,
    });

  const now = service._resolveClock(undefined, null, 'resolver.createCommitment');
  const expiresAt = addSecondsIso(body.scheduled_at, ruleSnapshot.arrival_window_seconds);

  service.db
    .prepare(`
      INSERT INTO commitments (
        commitment_id,
        schema_version,
        party_a_id,
        party_b_id,
        party_a_pub_key,
        party_b_pub_key,
        vertical,
        rule_id,
        rule_version_tag,
        rule_version,
        rule_snapshot_json,
        state,
        vertical_outcome,
        meeting_point_hint_json,
        first_arrival_party_id,
        anchor_pin_json,
        ephemeral_qr_nonce,
        scheduled_at,
        expires_at,
        anchor_dropped_at,
        presence_deadline_at,
        proximity_verified_at,
        resolved_at,
        metadata_json,
        created_at,
        updated_at
      ) VALUES (?, '1.0.0', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'CREATED', NULL, ?, NULL, NULL, NULL, ?, ?, NULL, NULL, NULL, NULL, ?, ?, ?)
    `)
    .run(
      commitmentId,
      body.party_a_id,
      body.party_b_id,
      body.party_a_pub_key,
      body.party_b_pub_key,
      body.vertical,
      body.rule_id,
      body.rule_version_tag,
      ruleVersion,
      JSON.stringify(ruleSnapshot),
      body.meeting_point_hint ? JSON.stringify(body.meeting_point_hint) : null,
      body.scheduled_at,
      expiresAt,
      body.metadata ? JSON.stringify(body.metadata) : null,
      now,
      now
    );

  let recorded;
  try {
    recorded = await service.recorderClient.appendEvent({
      commitment_id: commitmentId,
      event_type: 'COMMITMENT_CREATED',
      actor_id: body.party_a_id,
      party_a_id: body.party_a_id,
      party_b_id: body.party_b_id,
      party_a_pub_key: body.party_a_pub_key,
      party_b_pub_key: body.party_b_pub_key,
      rule_version: ruleVersion,
      payload: {
        from_state: null,
        to_state: 'CREATED',
        vertical: body.vertical,
        vertical_outcome: null,
      },
      occurred_at: now,
    });
  } catch (err) {
    service.db.prepare('DELETE FROM commitments WHERE commitment_id = ?').run(commitmentId);
    throw err;
  }

  const commitment = service.getCommitment(commitmentId);
  return {
    commitment,
    event: recorded.event,
    receipts: recorded.receipts,
    scoring_stub: null,
  };
}

/**
 * @param {object} service ResolverService core (state, locks, guards)
 * T1: Drop first-arrival GPS anchor pin (CREATED -> ANCHOR_DROPPED).
 * @param {string} commitmentId
 * @param {object} body
 */
async function dropAnchor(service, commitmentId, body) {
  validateAnchorDropRequest(body);
  return service._withCommitmentLock(commitmentId, async () => {
    const commitment = service._getInternalCommitment(commitmentId);
    service._assertPartyActor(commitment, body.party_id);

    if (commitment.state !== 'CREATED') {
      throw new ConflictError(
        'INVALID_STATE_TRANSITION',
        `Cannot drop anchor when commitment is in state '${commitment.state}'`,
        { current_state: commitment.state, expected_state: 'CREATED' }
      );
    }

    const evaluatedAt = service._resolveClock(
      body.evaluated_at,
      getCommitmentClockFloorIso(commitment),
      'resolver.dropAnchor'
    );
    if (Date.parse(evaluatedAt) > Date.parse(commitment.expires_at)) {
      throw new ConflictError(
        'INVALID_STATE_TRANSITION',
        'Cannot drop anchor after commitment arrival window (expires_at) has elapsed',
        { evaluated_at: evaluatedAt, expires_at: commitment.expires_at }
      );
    }

    service._assertPinTimestampInWindow(body.anchor_pin, evaluatedAt, 'anchor_pin');
    service._assertPinAccuracy(body.anchor_pin, commitment.rule_snapshot, 'anchor_pin');

    if (commitment.meeting_point_hint !== undefined && commitment.meeting_point_hint !== null) {
      const configuredRadius = commitment.rule_snapshot.vertical_params?.meeting_point_radius_meters;
      if (
        configuredRadius !== undefined &&
        (typeof configuredRadius !== 'number' || !Number.isFinite(configuredRadius) || configuredRadius <= 0)
      ) {
        throw new BadRequestError('INVALID_FIELD', 'vertical_params.meeting_point_radius_meters must be a positive finite number');
      }
      const radius =
        configuredRadius ??
        service.anchorMeetingRadiusMeters ??
        commitment.rule_snapshot.zone_a_min_meters;
      const distFromMeeting = haversineMeters(commitment.meeting_point_hint, body.anchor_pin);
      if (distFromMeeting > radius) {
        throw new UnprocessableError(
          'ANCHOR_OUTSIDE_MEETING_RADIUS',
          `Anchor pin is ${distFromMeeting.toFixed(2)}m from meeting_point_hint, exceeding radius ${radius}m`,
          {
            distance_meters: Number(distFromMeeting.toFixed(3)),
            meeting_point_radius_meters: radius,
          }
        );
      }
    }

    const ephemeralQrNonce = `qr_${crypto.randomBytes(12).toString('hex')}`;
    const bleChallenge = await service.bleChallengeAdapter.issueChallenge({
      commitment_id: commitmentId,
      qr_nonce: ephemeralQrNonce,
      party_a_id: commitment.party_a_id,
      party_b_id: commitment.party_b_id,
    });
    const presenceDeadlineAt = addSecondsIso(
      evaluatedAt,
      commitment.rule_snapshot.presence_timer_seconds
    );

    const { event, receipts } = await service.recorderClient.appendEvent({
      commitment_id: commitmentId,
      event_type: 'ANCHOR_DROPPED',
      actor_id: body.party_id,
      party_a_id: commitment.party_a_id,
      party_b_id: commitment.party_b_id,
      party_a_pub_key: commitment.party_a_pub_key,
      party_b_pub_key: commitment.party_b_pub_key,
      rule_version: commitment.rule_version,
      payload: {
        from_state: 'CREATED',
        to_state: 'ANCHOR_DROPPED',
        vertical: commitment.vertical,
        vertical_outcome: null,
      },
      occurred_at: evaluatedAt,
    });

    const updateRes = service.db
      .prepare(`
        UPDATE commitments
        SET state = 'ANCHOR_DROPPED',
            first_arrival_party_id = ?,
            anchor_pin_json = ?,
            ephemeral_qr_nonce = ?,
            anchor_dropped_at = ?,
            presence_deadline_at = ?,
            updated_at = ?
        WHERE commitment_id = ? AND state = 'CREATED'
      `)
      .run(
        body.party_id,
        JSON.stringify(body.anchor_pin),
        ephemeralQrNonce,
        evaluatedAt,
        presenceDeadlineAt,
        evaluatedAt,
        commitmentId
      );
    if (updateRes.changes !== 1) {
      throw new ConflictError(
        'INVALID_STATE_TRANSITION',
        'Commitment state changed concurrently before anchor drop could complete'
      );
    }

    return {
      commitment: service._getInternalCommitment(commitmentId),
      event,
      receipts,
      scoring_stub: null,
      ble_challenge: bleChallenge,
    };
  });
}

/**
 * @param {object} service ResolverService core (state, locks, guards)
 * T2: Cancel commitment before anchor drop (CREATED -> CANCELLED_PRE_ARRIVAL).
 * @param {string} commitmentId
 * @param {object} body
 */
async function cancelCommitment(service, commitmentId, body) {
  validateCancelRequest(body);
  return service._withCommitmentLock(commitmentId, async () => {
    const commitment = service._getInternalCommitment(commitmentId);
    service._assertPartyActor(commitment, body.party_id);

    if (commitment.state !== 'CREATED') {
      throw new ConflictError(
        'INVALID_STATE_TRANSITION',
        `Cannot cancel pre-arrival when commitment is in state '${commitment.state}'`,
        { current_state: commitment.state, expected_state: 'CREATED' }
      );
    }

    const evaluatedAt = service._resolveClock(
      body.evaluated_at,
      getCommitmentClockFloorIso(commitment),
      'resolver.cancelCommitment'
    );
    if (Date.parse(evaluatedAt) > Date.parse(commitment.expires_at)) {
      throw new ConflictError(
        'INVALID_STATE_TRANSITION',
        'Cannot cancel pre-arrival after expires_at has elapsed',
        { evaluated_at: evaluatedAt, expires_at: commitment.expires_at }
      );
    }

    const { event, receipts } = await service.recorderClient.appendEvent({
      commitment_id: commitmentId,
      event_type: 'COMMITMENT_CANCELLED_PRE_ARRIVAL',
      actor_id: body.party_id,
      party_a_id: commitment.party_a_id,
      party_b_id: commitment.party_b_id,
      party_a_pub_key: commitment.party_a_pub_key,
      party_b_pub_key: commitment.party_b_pub_key,
      rule_version: commitment.rule_version,
      payload: {
        from_state: 'CREATED',
        to_state: 'CANCELLED_PRE_ARRIVAL',
        vertical: commitment.vertical,
        vertical_outcome: null,
        reason: body.reason ?? null,
      },
      occurred_at: evaluatedAt,
    });

    const updateRes = service.db
      .prepare(`
        UPDATE commitments
        SET state = 'CANCELLED_PRE_ARRIVAL',
            resolved_at = ?,
            updated_at = ?
        WHERE commitment_id = ? AND state = 'CREATED'
      `)
      .run(evaluatedAt, evaluatedAt, commitmentId);
    if (updateRes.changes !== 1) {
      throw new ConflictError(
        'INVALID_STATE_TRANSITION',
        'Commitment state changed concurrently before cancel could complete'
      );
    }

    const updated = service.getCommitment(commitmentId);
    return {
      commitment: updated,
      event,
      receipts,
      scoring_stub: evaluateScoringStub({
        schema_version: '1.0.0',
        commitment_id: updated.commitment_id,
        party_id: body.party_id,
        vertical: updated.vertical,
        terminal_state: updated.state,
        rule_version: updated.rule_version,
        occurred_at: evaluatedAt,
      }),
    };
  });
}

module.exports = { createCommitment, dropAnchor, cancelCommitment };
