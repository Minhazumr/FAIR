'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const { createApp } = require('../src/app');
const { haversineMeters } = require('../src/common/geo');
const {
  ConflictError,
  ForbiddenError,
  NotFoundError,
  UnprocessableError,
} = require('../src/common/errors');
const { assertValidSchema } = require('./helpers/schema-validator');

const PARTY_A = 'simdev_party_a_0001';
const PARTY_B = 'simdev_party_b_0002';
const STRANGER = 'simdev_stranger_9999';
const KEY_A = 'a'.repeat(64);
const KEY_B = 'b'.repeat(64);

const ANCHOR_PIN = {
  lat: 23.733,
  lon: 90.3929,
  timestamp: '2026-12-09T10:02:00Z',
  accuracy_meters: 6.5,
};

// ~24.5m from ANCHOR_PIN (within 50m threshold)
const NEAR_PIN = {
  lat: 23.7332,
  lon: 90.393,
  timestamp: '2026-12-09T10:05:30Z',
  accuracy_meters: 8.0,
};

// ~420m from ANCHOR_PIN (Zone B: 50m < d <= 1000m)
const ZONE_B_PIN = {
  lat: 23.73678,
  lon: 90.3929,
  timestamp: '2026-12-09T10:15:30Z',
  accuracy_meters: 10.0,
};

// ~1500m from ANCHOR_PIN (Zone A: d > 1000m)
const ZONE_A_PIN = {
  lat: 23.7465,
  lon: 90.3929,
  timestamp: '2026-12-09T10:15:30Z',
  accuracy_meters: 10.0,
};

async function createSampleCommitment(app, overrides = {}) {
  const vertical = overrides.vertical || 'textbook_exchange';
  const ruleId = overrides.rule_id || `rule_${vertical}`;
  return app.resolver.createCommitment({
    party_a_id: PARTY_A,
    party_b_id: PARTY_B,
    party_a_pub_key: KEY_A,
    party_b_pub_key: KEY_B,
    vertical,
    rule_id: ruleId,
    rule_version_tag: overrides.rule_version_tag || '1.0.0',
    scheduled_at: '2026-12-09T10:00:00Z',
    ...overrides,
  });
}

describe('Deterministic Commitment FSM (T0..T9)', () => {
  it('verifies Haversine test pin distances around Dhaka campus coordinates', () => {
    const dNear = haversineMeters(ANCHOR_PIN, NEAR_PIN);
    const dZoneB = haversineMeters(ANCHOR_PIN, ZONE_B_PIN);
    const dZoneA = haversineMeters(ANCHOR_PIN, ZONE_A_PIN);

    assert.ok(dNear > 15 && dNear < 50, `Expected near pin <= 50m, got ${dNear}`);
    assert.ok(dZoneB > 50 && dZoneB <= 1000, `Expected Zone B pin in (50, 1000], got ${dZoneB}`);
    assert.ok(dZoneA > 1000, `Expected Zone A pin > 1000m, got ${dZoneA}`);
  });

  it('executes T0 -> T1 -> T4 (ble_qr) -> T9 COMPLETED across all 3 Phase 1 verticals', async () => {
    const cases = [
      { vertical: 'textbook_exchange', expectedOutcome: 'TEXTBOOK_EXCHANGED' },
      { vertical: 'equipment_loan', expectedOutcome: 'EQUIPMENT_LOAN_FULFILLED' },
      { vertical: 'tutor_booking', expectedOutcome: 'TUTOR_SESSION_COMPLETED' },
    ];

    for (const c of cases) {
      const app = createApp({
        useMockRecorder: true,
        testClockOverride: true,
        allowClientOccurredAt: true,
        allowOccurredAtSkew: true,
      });
      try {
        // T0
        const t0 = await createSampleCommitment(app, { vertical: c.vertical });
        assert.equal(t0.commitment.state, 'CREATED');
        assert.equal(t0.commitment.vertical_outcome, null);
        assert.equal(t0.event.event_type, 'COMMITMENT_CREATED');
        assertValidSchema(t0.commitment, 'commitment.schema.json');
        assertValidSchema(t0.event, 'recorder-event.schema.json');
        assertValidSchema(t0.receipts, 'receipt-proof.schema.json');

        // T1
        const t1 = await app.resolver.dropAnchor(t0.commitment.commitment_id, {
          party_id: PARTY_A,
          anchor_pin: ANCHOR_PIN,
          evaluated_at: '2026-12-09T10:02:00Z',
        });
        assert.equal(t1.commitment.state, 'ANCHOR_DROPPED');
        assert.equal(t1.commitment.first_arrival_party_id, PARTY_A);
        assert.ok(t1.commitment.ephemeral_qr_nonce.startsWith('qr_'));
        assert.equal(t1.event.event_type, 'ANCHOR_DROPPED');

        // T4 (ble_qr)
        const t4 = await app.resolver.submitProximityProof(t0.commitment.commitment_id, {
          schema_version: '1.0.0',
          commitment_id: t0.commitment.commitment_id,
          party_id: PARTY_B,
          proof_method: 'ble_qr',
          anchor_pin: ANCHOR_PIN,
          verifier_pin: NEAR_PIN,
          ble_handshake_token: t1.ble_challenge,
          qr_nonce: t1.commitment.ephemeral_qr_nonce,
          wifi_ip_match: null,
          evaluated_at: '2026-12-09T10:05:30Z',
        });
        assert.equal(t4.commitment.state, 'PROXIMITY_VERIFIED');
        assert.equal(t4.event.event_type, 'PROXIMITY_VERIFIED');

        // T9
        const t9 = await app.resolver.resolveCommitment(t0.commitment.commitment_id, {
          actor_id: PARTY_A,
          resolution_action: 'complete',
          evaluated_at: '2026-12-09T10:05:45Z',
        });
        assert.equal(t9.commitment.state, 'COMPLETED');
        assert.equal(t9.commitment.vertical_outcome, c.expectedOutcome);
        assert.equal(t9.event.event_type, 'COMMITMENT_COMPLETED');
        assert.equal(t9.scoring_stub.status, 'unimplemented_stub');
        assert.equal(t9.scoring_stub.activity_points_delta, null);
        assert.equal(t9.scoring_stub.fairness_points_delta, null);
        assertValidSchema(t9.commitment, 'commitment.schema.json');
        assertValidSchema(t9.scoring_stub, 'scoring-stub.schema.json', 'ScoringOutput');

        // Verify 1:1 Recorder events
        assert.equal(app.recorderClient.events.length, 4);
      } finally {
        app.close();
      }
    }
  });

  it('supports T4 wifi_fallback subnet verification and rejects mismatched Wi-Fi subnets', async () => {
    const app = createApp({
      useMockRecorder: true,
      testClockOverride: true,
      allowClientOccurredAt: true,
      allowOccurredAtSkew: true,
    });
    try {
      const t0 = await createSampleCommitment(app);
      const t1 = await app.resolver.dropAnchor(t0.commitment.commitment_id, {
        party_id: PARTY_B,
        anchor_pin: ANCHOR_PIN,
        evaluated_at: '2026-12-09T10:01:00Z',
      });

      // Mismatched subnet -> 422, no event emitted
      await assert.rejects(
        () =>
          app.resolver.submitProximityProof(t0.commitment.commitment_id, {
            schema_version: '1.0.0',
            commitment_id: t0.commitment.commitment_id,
            party_id: PARTY_A,
            proof_method: 'wifi_fallback',
            anchor_pin: ANCHOR_PIN,
            verifier_pin: NEAR_PIN,
            ble_handshake_token: null,
            qr_nonce: t1.commitment.ephemeral_qr_nonce,
            wifi_ip_match: {
              party_a_ip: '192.168.1.10',
              party_b_ip: '192.168.2.20',
              subnet_cidr: '192.168.1.0/24',
            },
            evaluated_at: '2026-12-09T10:04:00Z',
          }),
        (err) => err instanceof UnprocessableError && err.errorCode === 'WIFI_SUBNET_MISMATCH'
      );
      assert.equal(app.recorderClient.events.length, 2);

      // Valid subnet -> PROXIMITY_VERIFIED
      const t4 = await app.resolver.submitProximityProof(t0.commitment.commitment_id, {
        schema_version: '1.0.0',
        commitment_id: t0.commitment.commitment_id,
        party_id: PARTY_A,
        proof_method: 'wifi_fallback',
        anchor_pin: ANCHOR_PIN,
        verifier_pin: NEAR_PIN,
        ble_handshake_token: null,
        qr_nonce: t1.commitment.ephemeral_qr_nonce,
        wifi_ip_match: {
          party_a_ip: '192.168.1.10',
          party_b_ip: '192.168.1.42',
          subnet_cidr: '192.168.1.0/24',
        },
        evaluated_at: '2026-12-09T10:04:10Z',
      });
      assert.equal(t4.commitment.state, 'PROXIMITY_VERIFIED');
      assert.equal(t4.event.payload.proof_method, 'wifi_fallback');
    } finally {
      app.close();
    }
  });

  it('executes T2 CANCELLED_PRE_ARRIVAL and rejects cancel after anchor drop with 409', async () => {
    const app = createApp({
      useMockRecorder: true,
      testClockOverride: true,
      allowClientOccurredAt: true,
      allowOccurredAtSkew: true,
    });
    try {
      const c1 = await createSampleCommitment(app);
      const t2 = await app.resolver.cancelCommitment(c1.commitment.commitment_id, {
        party_id: PARTY_B,
        reason: 'schedule_conflict',
        evaluated_at: '2026-12-09T09:50:00Z',
      });
      assert.equal(t2.commitment.state, 'CANCELLED_PRE_ARRIVAL');
      assert.equal(t2.event.event_type, 'COMMITMENT_CANCELLED_PRE_ARRIVAL');
      assert.equal(t2.event.payload.reason, 'schedule_conflict');

      // Cannot cancel after anchor dropped
      const c2 = await createSampleCommitment(app);
      await app.resolver.dropAnchor(c2.commitment.commitment_id, {
        party_id: PARTY_A,
        anchor_pin: ANCHOR_PIN,
        evaluated_at: '2026-12-09T10:01:00Z',
      });
      const eventsBefore = app.recorderClient.events.length;
      await assert.rejects(
        () =>
          app.resolver.cancelCommitment(c2.commitment.commitment_id, {
            party_id: PARTY_B,
            evaluated_at: '2026-12-09T10:02:00Z',
          }),
        (err) => err instanceof ConflictError && err.errorCode === 'INVALID_STATE_TRANSITION'
      );
      assert.equal(app.recorderClient.events.length, eventsBefore);
    } finally {
      app.close();
    }
  });

  it('executes T3 EXPIRED only after expires_at', async () => {
    const app = createApp({
      useMockRecorder: true,
      testClockOverride: true,
      allowClientOccurredAt: true,
      allowOccurredAtSkew: true,
    });
    try {
      const c = await createSampleCommitment(app); // expires_at = 10:15:00Z

      // Before expires_at -> 409
      await assert.rejects(
        () =>
          app.resolver.resolveCommitment(c.commitment.commitment_id, {
            actor_id: 'system:resolver',
            evaluated_at: '2026-12-09T10:15:00Z',
          }),
        (err) => err instanceof ConflictError && err.errorCode === 'INVALID_STATE_TRANSITION'
      );
      assert.equal(app.recorderClient.events.length, 1);

      // After expires_at -> EXPIRED
      const t3 = await app.resolver.resolveCommitment(c.commitment.commitment_id, {
        actor_id: 'system:resolver',
        evaluated_at: '2026-12-09T10:15:01Z',
      });
      assert.equal(t3.commitment.state, 'EXPIRED');
      assert.equal(t3.event.event_type, 'COMMITMENT_EXPIRED');
    } finally {
      app.close();
    }
  });

  it('executes T5 ABANDONED_EARLY via explicit action and via first_party_pin distance', async () => {
    const app = createApp({
      useMockRecorder: true,
      testClockOverride: true,
      allowClientOccurredAt: true,
      allowOccurredAtSkew: true,
    });
    try {
      // Explicit abandon_early
      const c1 = await createSampleCommitment(app);
      await app.resolver.dropAnchor(c1.commitment.commitment_id, {
        party_id: PARTY_A,
        anchor_pin: ANCHOR_PIN,
        evaluated_at: '2026-12-09T10:01:00Z',
      }); // presence_deadline_at = 10:06:00Z

      // Party B cannot force abandon_early for Party A -> 403
      await assert.rejects(
        () =>
          app.resolver.resolveCommitment(c1.commitment.commitment_id, {
            actor_id: PARTY_B,
            resolution_action: 'abandon_early',
            evaluated_at: '2026-12-09T10:03:00Z',
          }),
        (err) => err instanceof ForbiddenError && err.statusCode === 403
      );

      const t5a = await app.resolver.resolveCommitment(c1.commitment.commitment_id, {
        actor_id: PARTY_A,
        resolution_action: 'abandon_early',
        evaluated_at: '2026-12-09T10:03:00Z',
      });
      assert.equal(t5a.commitment.state, 'ABANDONED_EARLY');
      assert.equal(t5a.event.event_type, 'ABANDONED_EARLY');

      // Via first_party_pin > threshold
      const c2 = await createSampleCommitment(app);
      await app.resolver.dropAnchor(c2.commitment.commitment_id, {
        party_id: PARTY_A,
        anchor_pin: ANCHOR_PIN,
        evaluated_at: '2026-12-09T10:01:00Z',
      });
      const t5b = await app.resolver.resolveCommitment(c2.commitment.commitment_id, {
        actor_id: 'system:resolver',
        first_party_pin: { ...ZONE_B_PIN, timestamp: '2026-12-09T10:04:00Z' },
        evaluated_at: '2026-12-09T10:04:00Z',
      });
      assert.equal(t5b.commitment.state, 'ABANDONED_EARLY');
    } finally {
      app.close();
    }
  });

  it('executes T6 PRESENCE_TIMER_EXPIRED when presence timer elapses with first_party_present=false', async () => {
    const app = createApp({
      useMockRecorder: true,
      testClockOverride: true,
      allowClientOccurredAt: true,
      allowOccurredAtSkew: true,
    });
    try {
      const c = await createSampleCommitment(app);
      await app.resolver.dropAnchor(c.commitment.commitment_id, {
        party_id: PARTY_A,
        anchor_pin: ANCHOR_PIN,
        evaluated_at: '2026-12-09T10:01:00Z',
      }); // presence_deadline_at = 10:06:00Z

      const t6 = await app.resolver.resolveCommitment(c.commitment.commitment_id, {
        actor_id: 'system:resolver',
        first_party_present: false,
        evaluated_at: '2026-12-09T10:06:00Z',
      });
      assert.equal(t6.commitment.state, 'PRESENCE_TIMER_EXPIRED');
      assert.equal(t6.event.event_type, 'PRESENCE_TIMER_EXPIRED');
    } finally {
      app.close();
    }
  });

  it('executes T7 NO_SHOW_ZONE_A (absent pin and >1000m pin) and T8 NO_SHOW_ZONE_B_SAFETY_TAX (50m..1000m)', async () => {
    const app = createApp({
      useMockRecorder: true,
      testClockOverride: true,
      allowClientOccurredAt: true,
      allowOccurredAtSkew: true,
    });
    try {
      // T7 with absent second_party_pin
      const c1 = await createSampleCommitment(app);
      await app.resolver.dropAnchor(c1.commitment.commitment_id, {
        party_id: PARTY_A,
        anchor_pin: ANCHOR_PIN,
        evaluated_at: '2026-12-09T10:01:00Z',
      }); // window_end = 10:15:00Z
      const t7Absent = await app.resolver.resolveCommitment(c1.commitment.commitment_id, {
        actor_id: 'system:resolver',
        first_party_present: true,
        second_party_pin: null,
        evaluated_at: '2026-12-09T10:15:00Z',
      });
      assert.equal(t7Absent.commitment.state, 'NO_SHOW_ZONE_A');
      assert.equal(t7Absent.event.event_type, 'NO_SHOW_ZONE_A');

      // T7 with second_party_pin > 1000m
      const c2 = await createSampleCommitment(app);
      await app.resolver.dropAnchor(c2.commitment.commitment_id, {
        party_id: PARTY_A,
        anchor_pin: ANCHOR_PIN,
        evaluated_at: '2026-12-09T10:01:00Z',
      });
      const t7Far = await app.resolver.resolveCommitment(c2.commitment.commitment_id, {
        actor_id: PARTY_A,
        first_party_present: true,
        second_party_pin: ZONE_A_PIN,
        evaluated_at: '2026-12-09T10:15:30Z',
      });
      assert.equal(t7Far.commitment.state, 'NO_SHOW_ZONE_A');
      assert.ok(t7Far.event.payload.distance_meters > 1000);

      // T8 with second_party_pin in (50m, 1000m]
      const c3 = await createSampleCommitment(app);
      await app.resolver.dropAnchor(c3.commitment.commitment_id, {
        party_id: PARTY_A,
        anchor_pin: ANCHOR_PIN,
        evaluated_at: '2026-12-09T10:01:00Z',
      });
      const t8 = await app.resolver.resolveCommitment(c3.commitment.commitment_id, {
        actor_id: PARTY_A,
        first_party_present: true,
        second_party_pin: ZONE_B_PIN,
        evaluated_at: '2026-12-09T10:15:30Z',
      });
      assert.equal(t8.commitment.state, 'NO_SHOW_ZONE_B_SAFETY_TAX');
      assert.equal(t8.event.event_type, 'NO_SHOW_ZONE_B_SAFETY_TAX');
      assert.ok(t8.event.payload.distance_meters > 50 && t8.event.payload.distance_meters <= 1000);
    } finally {
      app.close();
    }
  });

  it('uses configurable rule_snapshot thresholds rather than hardcoded 50m/1000m', async () => {
    const app = createApp({
      useMockRecorder: true,
      testClockOverride: true,
      allowClientOccurredAt: true,
      allowOccurredAtSkew: true,
      freezeDefaultRules: false,
    });
    try {
      // Custom rule with 600m proximity threshold and 2000m Zone A boundary
      const customRule = app.engine.createRule({
        rule_id: 'rule_textbook_exchange',
        vertical: 'textbook_exchange',
        rule_version_tag: '2.0.0',
        proximity_threshold_meters: 600,
        zone_a_min_meters: 2000,
        presence_timer_seconds: 300,
        arrival_window_seconds: 900,
      });

      const c = await createSampleCommitment(app, {
        rule_version_tag: '2.0.0',
        expected_rule_version: customRule.rule_version,
      });
      const t1 = await app.resolver.dropAnchor(c.commitment.commitment_id, {
        party_id: PARTY_A,
        anchor_pin: ANCHOR_PIN,
        evaluated_at: '2026-12-09T10:02:00Z',
      });

      // ZONE_B_PIN (~420m) is now ACCEPTED under 600m threshold!
      const t4 = await app.resolver.submitProximityProof(c.commitment.commitment_id, {
        schema_version: '1.0.0',
        commitment_id: c.commitment.commitment_id,
        party_id: PARTY_B,
        proof_method: 'ble_qr',
        anchor_pin: ANCHOR_PIN,
        verifier_pin: { ...ZONE_B_PIN, timestamp: '2026-12-09T10:05:00Z' },
        ble_handshake_token: t1.ble_challenge,
        qr_nonce: t1.commitment.ephemeral_qr_nonce,
        wifi_ip_match: null,
        evaluated_at: '2026-12-09T10:05:00Z',
      });
      assert.equal(t4.commitment.state, 'PROXIMITY_VERIFIED');
    } finally {
      app.close();
    }
  });

  it('enforces 403/404/409/422 rejections without emitting Recorder events', async () => {
    const app = createApp({
      useMockRecorder: true,
      testClockOverride: true,
      allowClientOccurredAt: true,
      allowOccurredAtSkew: true,
    });
    try {
      // 409 expected_rule_version mismatch at T0
      await assert.rejects(
        () =>
          createSampleCommitment(app, {
            expected_rule_version: `sha256:${'f'.repeat(64)}`,
          }),
        (err) => err instanceof ConflictError && err.errorCode === 'RULE_VERSION_MISMATCH'
      );
      assert.equal(app.recorderClient.events.length, 0);

      // 404 missing commitment
      await assert.rejects(
        () =>
          app.resolver.dropAnchor('cmt_missing_0001', {
            party_id: PARTY_A,
            anchor_pin: ANCHOR_PIN,
          }),
        (err) => err instanceof NotFoundError && err.statusCode === 404
      );

      const c = await createSampleCommitment(app);
      // 403 stranger dropping anchor
      await assert.rejects(
        () =>
          app.resolver.dropAnchor(c.commitment.commitment_id, {
            party_id: STRANGER,
            anchor_pin: ANCHOR_PIN,
            evaluated_at: '2026-12-09T10:02:00Z',
          }),
        (err) => err instanceof ForbiddenError && err.statusCode === 403
      );
      assert.equal(app.recorderClient.events.length, 1);

      const t1 = await app.resolver.dropAnchor(c.commitment.commitment_id, {
        party_id: PARTY_A,
        anchor_pin: ANCHOR_PIN,
        evaluated_at: '2026-12-09T10:02:00Z',
      });

      // 403 first_arrival_party_id submitting proximity-proof
      await assert.rejects(
        () =>
          app.resolver.submitProximityProof(c.commitment.commitment_id, {
            schema_version: '1.0.0',
            commitment_id: c.commitment.commitment_id,
            party_id: PARTY_A,
            proof_method: 'ble_qr',
            anchor_pin: ANCHOR_PIN,
            verifier_pin: NEAR_PIN,
            ble_handshake_token: t1.ble_challenge,
            qr_nonce: t1.commitment.ephemeral_qr_nonce,
            wifi_ip_match: null,
            evaluated_at: '2026-12-09T10:03:00Z',
          }),
        (err) => err instanceof ForbiddenError && err.statusCode === 403
      );

      // 422 PROXIMITY_THRESHOLD_EXCEEDED
      await assert.rejects(
        () =>
          app.resolver.submitProximityProof(c.commitment.commitment_id, {
            schema_version: '1.0.0',
            commitment_id: c.commitment.commitment_id,
            party_id: PARTY_B,
            proof_method: 'ble_qr',
            anchor_pin: ANCHOR_PIN,
            verifier_pin: { ...ZONE_B_PIN, timestamp: '2026-12-09T10:03:00Z' },
            ble_handshake_token: t1.ble_challenge,
            qr_nonce: t1.commitment.ephemeral_qr_nonce,
            wifi_ip_match: null,
            evaluated_at: '2026-12-09T10:03:00Z',
          }),
        (err) =>
          err instanceof UnprocessableError && err.errorCode === 'PROXIMITY_THRESHOLD_EXCEEDED'
      );

      // 422 INVALID_QR_NONCE
      await assert.rejects(
        () =>
          app.resolver.submitProximityProof(c.commitment.commitment_id, {
            schema_version: '1.0.0',
            commitment_id: c.commitment.commitment_id,
            party_id: PARTY_B,
            proof_method: 'ble_qr',
            anchor_pin: ANCHOR_PIN,
            verifier_pin: NEAR_PIN,
            ble_handshake_token: t1.ble_challenge,
            qr_nonce: 'qr_wrong_nonce_1234',
            wifi_ip_match: null,
            evaluated_at: '2026-12-09T10:03:00Z',
          }),
        (err) => err instanceof UnprocessableError && err.errorCode === 'INVALID_QR_NONCE'
      );

      // Still ANCHOR_DROPPED and only 2 events emitted
      assert.equal(app.resolver.getCommitment(c.commitment.commitment_id).state, 'ANCHOR_DROPPED');
      assert.equal(app.recorderClient.events.length, 2);
    } finally {
      app.close();
    }
  });

  it('ignores client evaluated_at override when testClockOverride is disabled', async () => {
    const app = createApp({ useMockRecorder: true, testClockOverride: false });
    try {
      const futureScheduled = new Date(Date.now() + 60_000).toISOString();
      const c = await app.resolver.createCommitment({
        party_a_id: PARTY_A,
        party_b_id: PARTY_B,
        party_a_pub_key: KEY_A,
        party_b_pub_key: KEY_B,
        vertical: 'textbook_exchange',
        rule_id: 'rule_textbook_exchange',
        rule_version_tag: '1.0.0',
        scheduled_at: futureScheduled,
      });

      // Even if client supplies an evaluated_at in the far future, server clock is used -> 409 not expired
      await assert.rejects(
        () =>
          app.resolver.resolveCommitment(c.commitment.commitment_id, {
            actor_id: 'system:resolver',
            evaluated_at: '2099-01-01T00:00:00Z',
          }),
        (err) => err instanceof ConflictError && err.errorCode === 'INVALID_STATE_TRANSITION'
      );
    } finally {
      app.close();
    }
  });
});
