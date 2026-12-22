'use strict';

// T3/T5/T6/T7/T8/T9 deterministic resolution, split from resolver/index.js
// (400-line cap). Body moved verbatim; `this` is now the `service` param.
// Resolution guards/states unchanged; scoring stays the gated stub call.

const { ConflictError, ForbiddenError } = require('../common/errors');
const { haversineMeters } = require('../common/geo');
const {
  TERMINAL_STATES,
  VERTICAL_OUTCOMES,
  validateResolveRequest,
} = require('../common/validation');
const { evaluateScoringStub } = require('../../scoring');
const { maxIso, getCommitmentClockFloorIso } = require('./commitment-record');

/**
 * @param {object} service ResolverService core (state, locks, guards)
 * T3, T5, T6, T7, T8, T9: Deterministically resolve commitment to a terminal state.
 * @param {string} commitmentId
 * @param {object} body
 */
async function resolveCommitment(service, commitmentId, body) {
  const req = validateResolveRequest(body);
  return service._withCommitmentLock(commitmentId, async () => {
    const commitment = service._getInternalCommitment(commitmentId);
    service._assertPartyOrSystemActor(commitment, req.actor_id);

    if (TERMINAL_STATES.has(commitment.state)) {
      throw new ConflictError(
        'INVALID_STATE_TRANSITION',
        `Commitment '${commitmentId}' is already in terminal state '${commitment.state}'`,
        { current_state: commitment.state }
      );
    }

    const evaluatedAt = service._resolveClock(
      req.evaluated_at,
      getCommitmentClockFloorIso(commitment),
      'resolver.resolveCommitment'
    );
    if (req.first_party_pin !== null) {
      service._assertPinTimestampInWindow(req.first_party_pin, evaluatedAt, 'first_party_pin');
      service._assertPinAccuracy(req.first_party_pin, commitment.rule_snapshot, 'first_party_pin');
    }
    if (req.second_party_pin !== null) {
      service._assertPinTimestampInWindow(req.second_party_pin, evaluatedAt, 'second_party_pin');
      service._assertPinAccuracy(req.second_party_pin, commitment.rule_snapshot, 'second_party_pin');
    }

    const evalMs = Date.parse(evaluatedAt);
    const rules = commitment.rule_snapshot;

    let nextState = null;
    let eventType = null;
    let verticalOutcome = null;
    let distanceMeters = null;

    if (commitment.state === 'CREATED') {
      // T3: Expire when evaluated_at > expires_at
      if (evalMs <= Date.parse(commitment.expires_at)) {
        throw new ConflictError(
          'INVALID_STATE_TRANSITION',
          'Commitment in CREATED state has not expired yet (evaluated_at <= expires_at)',
          { evaluated_at: evaluatedAt, expires_at: commitment.expires_at }
        );
      }
      nextState = 'EXPIRED';
      eventType = 'COMMITMENT_EXPIRED';
    } else if (commitment.state === 'PROXIMITY_VERIFIED') {
      // T9: Complete
      if (req.resolution_action === 'abandon_early') {
        throw new ConflictError(
          'INVALID_STATE_TRANSITION',
          'Cannot abandon_early after proximity has already been verified'
        );
      }
      nextState = 'COMPLETED';
      eventType = 'COMMITMENT_COMPLETED';
      verticalOutcome = VERTICAL_OUTCOMES[commitment.vertical];
    } else if (commitment.state === 'ANCHOR_DROPPED') {
      const presenceDeadlineMs = Date.parse(commitment.presence_deadline_at);
      const windowEnd = maxIso(commitment.expires_at, commitment.presence_deadline_at);
      const windowEndMs = Date.parse(windowEnd);

      const firstPartyDist = req.first_party_pin
        ? haversineMeters(commitment.anchor_pin, req.first_party_pin)
        : null;
      const firstPartyLeftRadius =
        firstPartyDist !== null && firstPartyDist > rules.proximity_threshold_meters;

      if (req.resolution_action === 'abandon_early' || firstPartyLeftRadius) {
        // T5: Abandon early
        if (
          req.actor_id !== commitment.first_arrival_party_id &&
          req.actor_id !== 'system:resolver'
        ) {
          throw new ForbiddenError(
            'FORBIDDEN',
            'Only first_arrival_party_id or system:resolver may trigger ABANDONED_EARLY'
          );
        }
        if (evalMs >= presenceDeadlineMs) {
          throw new ConflictError(
            'INVALID_STATE_TRANSITION',
            'Cannot transition to ABANDONED_EARLY at or after presence_deadline_at',
            { evaluated_at: evaluatedAt, presence_deadline_at: commitment.presence_deadline_at }
          );
        }
        nextState = 'ABANDONED_EARLY';
        eventType = 'ABANDONED_EARLY';
        if (firstPartyDist !== null) {
          distanceMeters = Number(firstPartyDist.toFixed(3));
        }
      } else if (evalMs >= presenceDeadlineMs && req.first_party_present === false) {
        // T6: Anti-lazy presence timer failed
        nextState = 'PRESENCE_TIMER_EXPIRED';
        eventType = 'PRESENCE_TIMER_EXPIRED';
      } else if (evalMs >= windowEndMs && req.first_party_present === true) {
        // T7 / T8: Zone A vs Zone B classification
        if (req.second_party_pin === null) {
          nextState = 'NO_SHOW_ZONE_A';
          eventType = 'NO_SHOW_ZONE_A';
        } else {
          const secondDist = haversineMeters(commitment.anchor_pin, req.second_party_pin);
          distanceMeters = Number(secondDist.toFixed(3));
          if (secondDist > rules.zone_a_min_meters) {
            nextState = 'NO_SHOW_ZONE_A';
            eventType = 'NO_SHOW_ZONE_A';
          } else if (secondDist > rules.proximity_threshold_meters) {
            nextState = 'NO_SHOW_ZONE_B_SAFETY_TAX';
            eventType = 'NO_SHOW_ZONE_B_SAFETY_TAX';
          } else {
            throw new ConflictError(
              'INVALID_STATE_TRANSITION',
              'second_party_pin is within proximity_threshold_meters; submit /proximity-proof instead of /resolve',
              {
                distance_meters: distanceMeters,
                proximity_threshold_meters: rules.proximity_threshold_meters,
              }
            );
          }
        }
      } else {
        throw new ConflictError(
          'INVALID_STATE_TRANSITION',
          'Deterministic resolution guards not satisfied at evaluated_at',
          {
            current_state: commitment.state,
            evaluated_at: evaluatedAt,
            presence_deadline_at: commitment.presence_deadline_at,
            window_end: windowEnd,
          }
        );
      }
    }

    const eventPayload = {
      from_state: commitment.state,
      to_state: nextState,
      vertical: commitment.vertical,
      vertical_outcome: verticalOutcome,
    };
    if (distanceMeters !== null) {
      eventPayload.distance_meters = distanceMeters;
    }

    const { event, receipts } = await service.recorderClient.appendEvent({
      commitment_id: commitmentId,
      event_type: eventType,
      actor_id: req.actor_id,
      party_a_id: commitment.party_a_id,
      party_b_id: commitment.party_b_id,
      party_a_pub_key: commitment.party_a_pub_key,
      party_b_pub_key: commitment.party_b_pub_key,
      rule_version: commitment.rule_version,
      payload: eventPayload,
      occurred_at: evaluatedAt,
    });

    const updateRes = service.db
      .prepare(`
        UPDATE commitments
        SET state = ?,
            vertical_outcome = ?,
            resolved_at = ?,
            updated_at = ?
        WHERE commitment_id = ? AND state = ?
      `)
      .run(nextState, verticalOutcome, evaluatedAt, evaluatedAt, commitmentId, commitment.state);
    if (updateRes.changes !== 1) {
      throw new ConflictError(
        'INVALID_STATE_TRANSITION',
        'Commitment state changed concurrently before resolution could complete'
      );
    }

    const updated = service.getCommitment(commitmentId);
    const partyForScoring =
      req.actor_id === 'system:resolver' ? updated.party_a_id : req.actor_id;

    return {
      commitment: updated,
      event,
      receipts,
      scoring_stub: evaluateScoringStub({
        schema_version: '1.0.0',
        commitment_id: updated.commitment_id,
        party_id: partyForScoring,
        vertical: updated.vertical,
        terminal_state: updated.state,
        rule_version: updated.rule_version,
        occurred_at: evaluatedAt,
      }),
    };
  });
}

module.exports = { resolveCommitment };
