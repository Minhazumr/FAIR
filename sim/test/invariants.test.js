'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createRecorder } = require('../../recorder/src');
const { SchemaValidator, computeRuleVersion } = require('../src/schema-validator');
const { verifyAllInvariants } = require('../src/invariants');

function buildFixtureData(tmpDir) {
  const otsDir = path.join(tmpDir, 'ots');
  const recorder = createRecorder({
    dbPath: path.join(tmpDir, 'recorder.db'),
    otsMode: 'mock_calendar',
    allowMockOts: true,
    allowOccurredAtSkew: true,
    otsDir,
  });

  const ruleSnapshot = {
    rule_id: 'rule_textbook_exchange',
    vertical: 'textbook_exchange',
    rule_version_tag: '1.0.0',
    proximity_threshold_meters: 50,
    zone_a_min_meters: 1000,
    presence_timer_seconds: 300,
    arrival_window_seconds: 900,
  };
  const ruleVersion = computeRuleVersion(ruleSnapshot);
  const partyA = 'simdev_party_a_0001';
  const partyB = 'simdev_party_b_0002';
  const keyA = 'a'.repeat(64);
  const keyB = 'b'.repeat(64);
  const cmtId = 'cmt_inv_test_0001';

  const ev1 = recorder.appendEvent({
    commitment_id: cmtId,
    event_type: 'COMMITMENT_CREATED',
    actor_id: partyA,
    party_a_id: partyA,
    party_b_id: partyB,
    party_a_pub_key: keyA,
    party_b_pub_key: keyB,
    rule_version: ruleVersion,
    payload: { from_state: null, to_state: 'CREATED', vertical: 'textbook_exchange', vertical_outcome: null },
    occurred_at: '2026-12-09T10:00:00Z',
  });
  const ev2 = recorder.appendEvent({
    commitment_id: cmtId,
    event_type: 'COMMITMENT_CANCELLED_PRE_ARRIVAL',
    actor_id: partyB,
    party_a_id: partyA,
    party_b_id: partyB,
    party_a_pub_key: keyA,
    party_b_pub_key: keyB,
    rule_version: ruleVersion,
    payload: { from_state: 'CREATED', to_state: 'CANCELLED_PRE_ARRIVAL', vertical: 'textbook_exchange', vertical_outcome: null, reason: 'test' },
    occurred_at: '2026-12-09T10:05:00Z',
  });

  return { recorder, otsDir, ruleSnapshot, ruleVersion, partyA, partyB, keyA, keyB, cmtId, ev1, ev2 };
}

describe('Invariant Verifier', () => {
  it('detects invalid FSM transitions, rule_version tampering, scoring math injection, and missing events', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-sim-inv-'));
    try {
      const f = buildFixtureData(tmpDir);
      const batch = await f.recorder.runBatch({ mode: 'mock_calendar' });
      const rcpt1 = f.recorder.getReceipts(f.ev1.event.event_id);
      const rcpt2 = f.recorder.getReceipts(f.ev2.event.event_id);
      const events = f.recorder.listEventsByCommitment(f.cmtId);
      const pubKey = f.recorder.recorderPubKey;
      f.recorder.close();

      const validCommitment = {
        schema_version: '1.0.0',
        commitment_id: f.cmtId,
        party_a_id: f.partyA,
        party_b_id: f.partyB,
        party_a_pub_key: f.keyA,
        party_b_pub_key: f.keyB,
        vertical: 'textbook_exchange',
        rule_id: 'rule_textbook_exchange',
        rule_version_tag: '1.0.0',
        rule_version: f.ruleVersion,
        rule_snapshot: f.ruleSnapshot,
        state: 'CANCELLED_PRE_ARRIVAL',
        vertical_outcome: null,
        first_arrival_party_id: null,
        anchor_pin: null,
        ephemeral_qr_nonce: null,
        scheduled_at: '2026-12-09T10:00:00Z',
        expires_at: '2026-12-09T10:15:00Z',
        anchor_dropped_at: null,
        presence_deadline_at: null,
        proximity_verified_at: null,
        resolved_at: '2026-12-09T10:05:00Z',
        created_at: '2026-12-09T10:00:00Z',
        updated_at: '2026-12-09T10:05:00Z',
      };

      const validScoringStub = {
        schema_version: '1.0.0',
        commitment_id: f.cmtId,
        party_id: f.partyB,
        activity_points_delta: null,
        fairness_points_delta: null,
        status: 'unimplemented_stub',
        evaluated_at: '2026-12-09T10:05:00Z',
      };

      const validator = new SchemaValidator();

      // Baseline passes
      const passRes = verifyAllInvariants({
        records: [
          {
            commitment: validCommitment,
            expected_terminal_state: 'CANCELLED_PRE_ARRIVAL',
            expected_event_count: 2,
            events,
            receipts: [rcpt1, rcpt2],
            scoring_stub: validScoringStub,
          },
        ],
        allEvents: events,
        batches: [batch],
        otsDir: f.otsDir,
        recorderPubKey: pubKey,
        validator,
      });
      assert.equal(passRes.passed, true);

      // Tamper test: missing event + scoring delta injection + rule_version mismatch
      const failRes = verifyAllInvariants({
        records: [
          {
            commitment: {
              ...validCommitment,
              rule_version: 'sha256:' + '0'.repeat(64),
            },
            expected_terminal_state: 'COMPLETED',
            expected_event_count: 3,
            events: [events[0]],
            receipts: [rcpt1],
            scoring_stub: {
              ...validScoringStub,
              activity_points_delta: 5,
            },
          },
        ],
        allEvents: events,
        batches: [batch],
        otsDir: f.otsDir,
        recorderPubKey: pubKey,
        validator,
      });
      assert.equal(failRes.passed, false);
      assert.ok(failRes.stats.rule_version_mismatches >= 1);
      assert.ok(failRes.stats.invalid_fsm_transitions >= 1);
      assert.ok(failRes.stats.missing_recorder_events >= 1);
      assert.ok(failRes.stats.scoring_stub_violations >= 1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
