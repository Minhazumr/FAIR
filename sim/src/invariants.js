'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { verifyEventChain, verifyOtsBinary, verifyReceiptBundle } = require('../../recorder/src');
const { computeRuleVersion } = require('./schema-validator');

/**
 * Canonical FSM transition table from docs/fsm.md (Spec 1.0.0).
 */
const ALLOWED_FSM_TRANSITIONS = Object.freeze({
  null: Object.freeze({
    COMMITMENT_CREATED: 'CREATED',
  }),
  CREATED: Object.freeze({
    ANCHOR_DROPPED: 'ANCHOR_DROPPED',
    COMMITMENT_CANCELLED_PRE_ARRIVAL: 'CANCELLED_PRE_ARRIVAL',
    COMMITMENT_EXPIRED: 'EXPIRED',
  }),
  ANCHOR_DROPPED: Object.freeze({
    PROXIMITY_VERIFIED: 'PROXIMITY_VERIFIED',
    ABANDONED_EARLY: 'ABANDONED_EARLY',
    PRESENCE_TIMER_EXPIRED: 'PRESENCE_TIMER_EXPIRED',
    NO_SHOW_ZONE_A: 'NO_SHOW_ZONE_A',
    NO_SHOW_ZONE_B_SAFETY_TAX: 'NO_SHOW_ZONE_B_SAFETY_TAX',
  }),
  PROXIMITY_VERIFIED: Object.freeze({
    COMMITMENT_COMPLETED: 'COMPLETED',
  }),
});

const TERMINAL_STATES = new Set([
  'COMPLETED',
  'CANCELLED_PRE_ARRIVAL',
  'EXPIRED',
  'ABANDONED_EARLY',
  'PRESENCE_TIMER_EXPIRED',
  'NO_SHOW_ZONE_A',
  'NO_SHOW_ZONE_B_SAFETY_TAX',
]);

const EXPECTED_VERTICAL_OUTCOMES = Object.freeze({
  textbook_exchange: 'TEXTBOOK_EXCHANGED',
  equipment_loan: 'EQUIPMENT_LOAN_FULFILLED',
  tutor_booking: 'TUTOR_SESSION_COMPLETED',
});

/**
 * Evaluate end-to-end simulation invariants across commitments, Recorder events,
 * signed receipts, Merkle batches, OTS artifacts, schemas, and scope exclusions.
 *
 * @param {{
 *   records: Array<object>,
 *   allEvents: Array<object>,
 *   batches: Array<object>,
 *   otsDir: string,
 *   recorderPubKey: string,
 *   validator: import('./schema-validator').SchemaValidator,
 *   negativeProbes?: Array<object>,
 *   partyRoutingCounts?: { expected: number, actual: number }
 * }} input
 */
function verifyAllInvariants(input) {
  const {
    records,
    allEvents,
    batches,
    otsDir,
    recorderPubKey,
    validator,
    negativeProbes = [],
    partyRoutingCounts = null,
  } = input;

  const violations = [];
  const stats = {
    commitments_checked: records.length,
    events_checked: allEvents.length,
    batches_checked: batches.length,
    negative_probes_checked: negativeProbes.length,
    invalid_fsm_transitions: 0,
    rule_version_mismatches: 0,
    schema_validation_errors: 0,
    receipt_verification_failures: 0,
    http_receipt_verification_failures: 0,
    ots_binary_failures: 0,
    missing_recorder_events: 0,
    chain_integrity_errors: 0,
    scoring_stub_violations: 0,
    non_mock_ots_violations: 0,
    negative_probe_failures: 0,
  };

  // 1. Verify global Recorder event hash chain (seq 1..N contiguous, prev_hash linked, event_hash valid)
  const sortedEvents = [...allEvents].sort((a, b) => a.seq - b.seq);
  const chainCheck = verifyEventChain(sortedEvents);
  if (!chainCheck.valid) {
    stats.chain_integrity_errors += chainCheck.errors.length;
    for (const err of chainCheck.errors) {
      violations.push(`RECORDER_CHAIN: ${err}`);
    }
  }
  for (let i = 0; i < sortedEvents.length; i += 1) {
    if (sortedEvents[i].seq !== i + 1) {
      stats.chain_integrity_errors += 1;
      violations.push(`RECORDER_SEQ_GAP: expected seq=${i + 1}, got ${sortedEvents[i].seq}`);
      break;
    }
  }

  let totalExpectedEvents = 0;

  // 2. Per-commitment FSM, schema, rule_version, receipt, and scoring-stub checks
  for (const rec of records) {
    const cmt = rec.commitment;
    const cmtEvents = [...(rec.events || [])].sort((a, b) => a.seq - b.seq);
    const receipts = rec.receipts || [];

    // Schema validate CommitmentRecord
    const cmtSchemaRes = validator.validate(cmt, 'commitment.schema.json');
    if (!cmtSchemaRes.valid) {
      stats.schema_validation_errors += cmtSchemaRes.errors.length;
      violations.push(`SCHEMA_COMMITMENT(${cmt.commitment_id}): ${cmtSchemaRes.errors.join('; ')}`);
    }

    // Schema validate ProximityProof if present
    if (rec.proximity_proof) {
      const ppSchemaRes = validator.validate(rec.proximity_proof, 'proximity-proof.schema.json');
      if (!ppSchemaRes.valid) {
        stats.schema_validation_errors += ppSchemaRes.errors.length;
        violations.push(
          `SCHEMA_PROXIMITY_PROOF(${cmt.commitment_id}): ${ppSchemaRes.errors.join('; ')}`
        );
      }
    }

    // Verify rule_version == sha256(JCS(rule_snapshot))
    const computedRuleVersion = computeRuleVersion(cmt.rule_snapshot);
    if (computedRuleVersion !== cmt.rule_version) {
      stats.rule_version_mismatches += 1;
      violations.push(
        `RULE_VERSION_MISMATCH(${cmt.commitment_id}): expected ${computedRuleVersion}, got ${cmt.rule_version}`
      );
    }

    // Verify terminal state & vertical outcome
    if (!TERMINAL_STATES.has(cmt.state)) {
      stats.invalid_fsm_transitions += 1;
      violations.push(`NON_TERMINAL_COMMITMENT(${cmt.commitment_id}): state=${cmt.state}`);
    }
    if (rec.expected_terminal_state && cmt.state !== rec.expected_terminal_state) {
      stats.invalid_fsm_transitions += 1;
      violations.push(
        `UNEXPECTED_TERMINAL_STATE(${cmt.commitment_id}): expected ${rec.expected_terminal_state}, got ${cmt.state}`
      );
    }
    if (cmt.state === 'COMPLETED') {
      const expectedOutcome = EXPECTED_VERTICAL_OUTCOMES[cmt.vertical];
      if (cmt.vertical_outcome !== expectedOutcome) {
        stats.invalid_fsm_transitions += 1;
        violations.push(
          `VERTICAL_OUTCOME_MISMATCH(${cmt.commitment_id}): expected ${expectedOutcome}, got ${cmt.vertical_outcome}`
        );
      }
    } else if (cmt.vertical_outcome !== null) {
      stats.invalid_fsm_transitions += 1;
      violations.push(
        `NON_NULL_VERTICAL_OUTCOME(${cmt.commitment_id}): state=${cmt.state} has vertical_outcome=${cmt.vertical_outcome}`
      );
    }

    // Verify FSM transition path against ALLOWED_FSM_TRANSITIONS
    if (cmtEvents.length === 0) {
      stats.missing_recorder_events += 1;
      violations.push(`MISSING_EVENTS(${cmt.commitment_id}): zero Recorder events`);
    } else {
      let currentState = null;
      for (const ev of cmtEvents) {
        const evSchemaRes = validator.validate(ev, 'recorder-event.schema.json');
        if (!evSchemaRes.valid) {
          stats.schema_validation_errors += evSchemaRes.errors.length;
          violations.push(
            `SCHEMA_EVENT(${ev.event_id}): ${evSchemaRes.errors.join('; ')}`
          );
        }

        const stateKey = currentState === null ? 'null' : currentState;
        const allowedMap = ALLOWED_FSM_TRANSITIONS[stateKey];
        const expectedNextState = allowedMap ? allowedMap[ev.event_type] : undefined;
        if (
          !expectedNextState ||
          ev.payload.from_state !== currentState ||
          ev.payload.to_state !== expectedNextState
        ) {
          stats.invalid_fsm_transitions += 1;
          violations.push(
            `INVALID_FSM_TRANSITION(${cmt.commitment_id}, ${ev.event_id}): from=${ev.payload.from_state} via ${ev.event_type} -> ${ev.payload.to_state} (expected from=${currentState})`
          );
        }
        currentState = expectedNextState || ev.payload.to_state;
      }
      if (currentState !== cmt.state) {
        stats.invalid_fsm_transitions += 1;
        violations.push(
          `FINAL_STATE_MISMATCH(${cmt.commitment_id}): event trace ended at ${currentState}, commitment state is ${cmt.state}`
        );
      }
    }

    // Verify 1:1 Recorder event parity
    if (rec.expected_event_count !== undefined && cmtEvents.length !== rec.expected_event_count) {
      stats.missing_recorder_events += Math.abs(rec.expected_event_count - cmtEvents.length);
      violations.push(
        `EVENT_PARITY_MISMATCH(${cmt.commitment_id}): expected ${rec.expected_event_count} events, found ${cmtEvents.length}`
      );
    }
    totalExpectedEvents += rec.expected_event_count ?? cmtEvents.length;

    // Verify every signed receipt bundle (schema + dual Ed25519 + Merkle proof + OTS anchor)
    if (receipts.length !== cmtEvents.length) {
      stats.missing_recorder_events += Math.abs(cmtEvents.length - receipts.length);
      violations.push(
        `RECEIPT_COUNT_MISMATCH(${cmt.commitment_id}): ${cmtEvents.length} events vs ${receipts.length} receipts`
      );
    }

    for (const bundle of receipts) {
      const rcptSchemaRes = validator.validate(bundle, 'receipt-proof.schema.json');
      if (!rcptSchemaRes.valid) {
        stats.schema_validation_errors += rcptSchemaRes.errors.length;
        violations.push(
          `SCHEMA_RECEIPT(${bundle.event_id}): ${rcptSchemaRes.errors.join('; ')}`
        );
      }

      const verifyRes = verifyReceiptBundle(bundle, {
        expectedRecorderPubKey: recorderPubKey,
        requireBatched: true,
      });
      if (
        !verifyRes.valid ||
        !verifyRes.party_a_signature_valid ||
        !verifyRes.party_b_signature_valid ||
        !verifyRes.merkle_proof_valid ||
        !verifyRes.ots_anchor_valid
      ) {
        stats.receipt_verification_failures += 1;
        violations.push(
          `RECEIPT_VERIFY_FAILED(${bundle.event_id}): ${verifyRes.errors.join('; ')}`
        );
      }

      if (bundle.ots_anchor && bundle.ots_anchor.mode !== 'mock_calendar') {
        stats.non_mock_ots_violations += 1;
        violations.push(
          `NON_MOCK_OTS_MODE(${bundle.event_id}): mode=${bundle.ots_anchor.mode}`
        );
      }
    }

    for (const httpVerify of rec.http_verifications || []) {
      if (
        !httpVerify.valid ||
        !httpVerify.party_a_signature_valid ||
        !httpVerify.party_b_signature_valid ||
        !httpVerify.merkle_proof_valid ||
        !httpVerify.ots_anchor_valid
      ) {
        stats.http_receipt_verification_failures += 1;
        violations.push(
          `HTTP_VERIFY_FAILED(${cmt.commitment_id}): ${JSON.stringify(httpVerify)}`
        );
      }
    }

    // Verify empty scoring stub invariant
    if (!rec.scoring_stub) {
      stats.scoring_stub_violations += 1;
      violations.push(`MISSING_SCORING_STUB(${cmt.commitment_id})`);
    } else {
      const stubSchema = validator.validate(
        rec.scoring_stub,
        'scoring-stub.schema.json',
        'ScoringOutput'
      );
      if (!stubSchema.valid) {
        stats.schema_validation_errors += stubSchema.errors.length;
        violations.push(
          `SCHEMA_SCORING_STUB(${cmt.commitment_id}): ${stubSchema.errors.join('; ')}`
        );
      }
      if (
        rec.scoring_stub.status !== 'unimplemented_stub' ||
        rec.scoring_stub.activity_points_delta !== null ||
        rec.scoring_stub.fairness_points_delta !== null
      ) {
        stats.scoring_stub_violations += 1;
        violations.push(
          `SCORING_STUB_NON_EMPTY(${cmt.commitment_id}): ${JSON.stringify(rec.scoring_stub)}`
        );
      }
    }
  }

  if (allEvents.length !== totalExpectedEvents) {
    stats.missing_recorder_events += Math.abs(totalExpectedEvents - allEvents.length);
    violations.push(
      `GLOBAL_EVENT_PARITY_MISMATCH: expected ${totalExpectedEvents}, got ${allEvents.length}`
    );
  }

  // 3. Verify Merkle batches & .ots binary proofs on disk (mock_calendar only)
  let batchedEventCount = 0;
  for (const batch of batches) {
    if (batch.status !== 'batched') continue;
    batchedEventCount += batch.event_count;
    if (!batch.ots_anchor || batch.ots_anchor.mode !== 'mock_calendar') {
      stats.non_mock_ots_violations += 1;
      violations.push(`BATCH_NON_MOCK_OTS(${batch.batch_id})`);
    }
    const otsPath = path.join(otsDir, `${batch.batch_id}.ots`);
    if (!fs.existsSync(otsPath)) {
      stats.ots_binary_failures += 1;
      violations.push(`MISSING_OTS_FILE(${batch.batch_id}): ${otsPath}`);
    } else {
      const otsCheck = verifyOtsBinary(fs.readFileSync(otsPath), {
        expectedMerkleRoot: batch.merkle_root,
      });
      if (!otsCheck.valid) {
        stats.ots_binary_failures += 1;
        violations.push(`INVALID_OTS_BINARY(${batch.batch_id}): ${otsCheck.errors.join('; ')}`);
      }
    }
  }

  if (batchedEventCount !== allEvents.length) {
    stats.missing_recorder_events += Math.abs(allEvents.length - batchedEventCount);
    violations.push(
      `UNBATCHED_EVENTS_REMAINING: ${allEvents.length} total events vs ${batchedEventCount} batched`
    );
  }

  // 4. Negative / invalid transition probes must have been rejected without emitting events
  for (const probe of negativeProbes) {
    if (!probe.passed) {
      stats.negative_probe_failures += 1;
      violations.push(`NEGATIVE_PROBE_FAILED(${probe.name}): ${probe.reason}`);
    }
  }

  // 5. Router party commitment index parity
  if (partyRoutingCounts && partyRoutingCounts.expected !== partyRoutingCounts.actual) {
    violations.push(
      `ROUTER_PARTY_INDEX_MISMATCH: expected ${partyRoutingCounts.expected} party commitment entries, got ${partyRoutingCounts.actual}`
    );
  }

  const passed = violations.length === 0;
  return {
    passed,
    stats,
    violations,
    summary: {
      zero_invalid_fsm_transitions: stats.invalid_fsm_transitions === 0,
      receipt_verification_rate:
        allEvents.length > 0 && stats.receipt_verification_failures === 0 && stats.http_receipt_verification_failures === 0
          ? 1.0
          : 0.0,
      zero_missing_recorder_events: stats.missing_recorder_events === 0 && stats.chain_integrity_errors === 0,
      schema_validation_pass_rate: stats.schema_validation_errors === 0 ? 1.0 : 0.0,
      rule_version_determinism_rate: stats.rule_version_mismatches === 0 ? 1.0 : 0.0,
      mock_ots_only: stats.non_mock_ots_violations === 0 && stats.ots_binary_failures === 0,
      scoring_stub_empty_invariant: stats.scoring_stub_violations === 0,
    },
  };
}

module.exports = {
  ALLOWED_FSM_TRANSITIONS,
  TERMINAL_STATES,
  EXPECTED_VERTICAL_OUTCOMES,
  verifyAllInvariants,
};
