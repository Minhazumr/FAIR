'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { startServer } = require('../src/server');
const { createApp } = require('../src/app');
const { LiveRecorderClient } = require('../src/recorder-adapter/live-recorder-client');
const { MockRecorderClient } = require('../src/recorder-adapter/mock-recorder-client');
const {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  UnprocessableError,
} = require('../src/common/errors');
const { verifyOtsBinary } = require('../../recorder/src');

const PARTY_A = 'simdev_party_a_0001';
const PARTY_B = 'simdev_party_b_0002';
const STRANGER = 'simdev_stranger_9999';
const KEY_A = 'a'.repeat(64);
const KEY_B = 'b'.repeat(64);

const CLIENT_KEY = 'client-secret-key-1';
const SERVICE_KEY = 'service-secret-key-1';
const ADMIN_KEY = 'admin-secret-key-1';

async function httpJson(baseUrl, method, urlPath, body, headers = {}) {
  const reqHeaders = { ...headers };
  if (body !== undefined) {
    reqHeaders['Content-Type'] = 'application/json';
  }
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: reqHeaders,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  return {
    status: res.status,
    headers: res.headers,
    body: text ? JSON.parse(text) : null,
  };
}

describe('Backend Security Hardening (H-01..H-19 non-core)', () => {
  it('H-01 & H-18: fails closed without keys, enforces roles, rate limits with Retry-After, and hides 500 internals', async () => {
    // 1. Fail closed when no API keys are configured
    const unconfigured = await startServer({
      port: 0,
      dbPath: ':memory:',
      useMockRecorder: true,
    });
    try {
      const base = `http://127.0.0.1:${unconfigured.address.port}`;
      assert.equal(unconfigured.address.address, '127.0.0.1');

      // Public read-only endpoints still work
      const healthRes = await httpJson(base, 'GET', '/health');
      assert.equal(healthRes.status, 200);
      const rulesRes = await httpJson(base, 'GET', '/api/v1/engine/rules');
      assert.equal(rulesRes.status, 200);
      const pubkeyRes = await httpJson(base, 'GET', '/api/v1/recorder/pubkey');
      assert.equal(pubkeyRes.status, 200);
      assert.match(pubkeyRes.body.recorder_pub_key, /^[0-9a-f]{64}$/);
      assert.equal(pubkeyRes.body.algorithm, 'Ed25519');
      const wellKnownRes = await httpJson(base, 'GET', '/.well-known/fair-recorder.json');
      assert.equal(wellKnownRes.status, 200);
      assert.equal(wellKnownRes.body.recorder_pub_key, pubkeyRes.body.recorder_pub_key);

      // Protected endpoint fails closed with 401
      const noKeyRes = await httpJson(base, 'POST', '/api/v1/resolver/commitments', {});
      assert.equal(noKeyRes.status, 401);
      assert.equal(noKeyRes.body.error_code, 'UNAUTHORIZED');
    } finally {
      await unconfigured.close();
    }

    // 2. Role authorization, Bearer token support, rate limit, and generic 500
    const running = await startServer({
      port: 0,
      dbPath: ':memory:',
      useMockRecorder: true,
      apiKeys: {
        client: CLIENT_KEY,
        service: SERVICE_KEY,
        admin: ADMIN_KEY,
      },
      rateLimitMax: 6,
      rateLimitWindowMs: 60000,
    });
    try {
      const base = `http://127.0.0.1:${running.address.port}`;

      // Missing key -> 401
      const missingRes = await httpJson(base, 'GET', '/api/v1/router/parties/simdev_party_a_0001/commitments');
      assert.equal(missingRes.status, 401);

      // Client key forbidden on POST /api/v1/engine/rules and POST /api/v1/recorder/batches/run
      const clientRuleRes = await httpJson(
        base,
        'POST',
        '/api/v1/engine/rules',
        {},
        { 'X-API-Key': CLIENT_KEY }
      );
      assert.equal(clientRuleRes.status, 403);
      assert.equal(clientRuleRes.body.error_code, 'FORBIDDEN');

      const clientBatchRes = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/batches/run',
        {},
        { Authorization: `Bearer ${CLIENT_KEY}` }
      );
      assert.equal(clientBatchRes.status, 403);

      // Client & Admin keys forbidden on POST /api/v1/recorder/events (service ONLY)
      const adminEventsRes = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        {},
        { 'X-API-Key': ADMIN_KEY }
      );
      assert.equal(adminEventsRes.status, 403);

      // Bearer auth works for client role on router
      const okRouterRes = await httpJson(
        base,
        'GET',
        `/api/v1/router/parties/${PARTY_A}/commitments`,
        undefined,
        { Authorization: `Bearer ${CLIENT_KEY}` }
      );
      assert.equal(okRouterRes.status, 200);

      // 6th request succeeds; 7th request hits rate limit 429 with Retry-After
      const sixthRes = await httpJson(base, 'GET', '/health');
      assert.equal(sixthRes.status, 200);
      const rateLimitedRes = await httpJson(base, 'GET', '/health');
      assert.equal(rateLimitedRes.status, 429);
      assert.equal(rateLimitedRes.body.error_code, 'RATE_LIMIT_EXCEEDED');
      assert.ok(Number(rateLimitedRes.headers.get('retry-after')) >= 1);
    } finally {
      await running.close();
    }

    // 3. Generic 500 never leaks internal err.message
    const crashApp = createApp({
      useMockRecorder: true,
      apiKeys: { client: CLIENT_KEY },
    });
    const origError = console.error;
    let logged = false;
    console.error = () => {
      logged = true;
    };
    const http = require('node:http');
    const server = http.createServer(crashApp.handler);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      crashApp.router.getPartyCommitments = () => {
        throw new Error('SENSITIVE_DB_SECRET_LEAK');
      };
      const port = server.address().port;
      const errRes = await httpJson(
        `http://127.0.0.1:${port}`,
        'GET',
        `/api/v1/router/parties/${PARTY_A}/commitments`,
        undefined,
        { 'X-API-Key': CLIENT_KEY }
      );
      assert.equal(errRes.status, 500);
      assert.deepEqual(errRes.body, {
        error_code: 'INTERNAL_SERVER_ERROR',
        message: 'Internal server error',
      });
      assert.equal(logged, true);
    } finally {
      console.error = origError;
      await new Promise((resolve) => server.close(resolve));
      crashApp.close();
    }
  });

  it('H-03(a)-(f): enforces nonce stripping, HMAC BLE challenge, accuracy ceiling, meeting radius, pin skew, and drops verifier_signature', async () => {
    const app = createApp({
      useMockRecorder: true,
      testClockOverride: true,
      allowClientOccurredAt: true,
      allowOccurredAtSkew: true,
      bleChallengeSecret: 'super-secret-ble-hmac-key',
      pinTimestampSkewSeconds: 300,
    });
    try {
      const c0 = await app.resolver.createCommitment({
        party_a_id: PARTY_A,
        party_b_id: PARTY_B,
        party_a_pub_key: KEY_A,
        party_b_pub_key: KEY_B,
        vertical: 'textbook_exchange',
        rule_id: 'rule_textbook_exchange',
        rule_version_tag: '1.0.0',
        scheduled_at: '2026-12-09T10:00:00Z',
        meeting_point_hint: { lat: 23.733, lon: 90.3929, label: 'Library' },
      });
      assert.equal(c0.commitment.ephemeral_qr_nonce, null);

      // (e) Anchor outside meeting radius (> 1000m) -> 422 ANCHOR_OUTSIDE_MEETING_RADIUS
      await assert.rejects(
        () =>
          app.resolver.dropAnchor(c0.commitment.commitment_id, {
            party_id: PARTY_A,
            anchor_pin: {
              lat: 23.7465,
              lon: 90.3929,
              timestamp: '2026-12-09T10:02:00Z',
              accuracy_meters: 5,
            },
            evaluated_at: '2026-12-09T10:02:00Z',
          }),
        (err) => err instanceof UnprocessableError && err.errorCode === 'ANCHOR_OUTSIDE_MEETING_RADIUS'
      );

      // (f) Pin timestamp out of window -> 422 PIN_TIMESTAMP_OUT_OF_WINDOW
      await assert.rejects(
        () =>
          app.resolver.dropAnchor(c0.commitment.commitment_id, {
            party_id: PARTY_A,
            anchor_pin: {
              lat: 23.733,
              lon: 90.3929,
              timestamp: '2026-12-09T09:50:00Z',
              accuracy_meters: 5,
            },
            evaluated_at: '2026-12-09T10:02:00Z',
          }),
        (err) => err instanceof UnprocessableError && err.errorCode === 'PIN_TIMESTAMP_OUT_OF_WINDOW'
      );

      // (d) Accuracy ceiling exceeded (> 50m) -> 422 ACCURACY_CEILING_EXCEEDED
      await assert.rejects(
        () =>
          app.resolver.dropAnchor(c0.commitment.commitment_id, {
            party_id: PARTY_A,
            anchor_pin: {
              lat: 23.733,
              lon: 90.3929,
              timestamp: '2026-12-09T10:02:00Z',
              accuracy_meters: 55,
            },
            evaluated_at: '2026-12-09T10:02:00Z',
          }),
        (err) => err instanceof UnprocessableError && err.errorCode === 'ACCURACY_CEILING_EXCEEDED'
      );

      // Valid dropAnchor returns ephemeral_qr_nonce and ble_challenge
      const anchorPin = {
        lat: 23.733,
        lon: 90.3929,
        timestamp: '2026-12-09T10:02:00Z',
        accuracy_meters: 6.5,
      };
      const c1 = await app.resolver.dropAnchor(c0.commitment.commitment_id, {
        party_id: PARTY_A,
        anchor_pin: anchorPin,
        evaluated_at: '2026-12-09T10:02:00Z',
      });
      assert.ok(c1.commitment.ephemeral_qr_nonce.startsWith('qr_'));
      assert.match(c1.ble_challenge, /^ble_ch_[0-9a-f]{64}$/);

      // (a) Non-anchor reads strip ephemeral_qr_nonce
      assert.equal(app.resolver.getCommitment(c0.commitment.commitment_id).ephemeral_qr_nonce, null);
      const partyHistory = app.router.getPartyCommitments(PARTY_A);
      assert.equal(partyHistory.commitments[0].ephemeral_qr_nonce, null);
      const routed = await app.router.routeCommitment(c0.commitment.commitment_id);
      assert.equal(routed.commitment.ephemeral_qr_nonce, null);

      // (c) verifier_signature is rejected as UNKNOWN_FIELD (400)
      await assert.rejects(
        () =>
          app.resolver.submitProximityProof(c0.commitment.commitment_id, {
            schema_version: '1.0.0',
            commitment_id: c0.commitment.commitment_id,
            party_id: PARTY_B,
            proof_method: 'ble_qr',
            anchor_pin: anchorPin,
            verifier_pin: {
              lat: 23.7332,
              lon: 90.393,
              timestamp: '2026-12-09T10:05:30Z',
              accuracy_meters: 8,
            },
            ble_handshake_token: c1.ble_challenge,
            qr_nonce: c1.commitment.ephemeral_qr_nonce,
            wifi_ip_match: null,
            verifier_signature: 'a'.repeat(128),
          }),
        (err) => err instanceof BadRequestError && err.errorCode === 'UNKNOWN_FIELD'
      );

      // (f) anchor_pin timestamp mismatch -> 422 ANCHOR_PIN_MISMATCH
      await assert.rejects(
        () =>
          app.resolver.submitProximityProof(c0.commitment.commitment_id, {
            schema_version: '1.0.0',
            commitment_id: c0.commitment.commitment_id,
            party_id: PARTY_B,
            proof_method: 'ble_qr',
            anchor_pin: { ...anchorPin, timestamp: '2026-12-09T10:03:00Z' },
            verifier_pin: {
              lat: 23.7332,
              lon: 90.393,
              timestamp: '2026-12-09T10:05:30Z',
              accuracy_meters: 8,
            },
            ble_handshake_token: c1.ble_challenge,
            qr_nonce: c1.commitment.ephemeral_qr_nonce,
            wifi_ip_match: null,
            evaluated_at: '2026-12-09T10:05:30Z',
          }),
        (err) => err instanceof UnprocessableError && err.errorCode === 'ANCHOR_PIN_MISMATCH'
      );

      // (b) Invalid BLE handshake token -> 422 INVALID_BLE_HANDSHAKE_TOKEN
      await assert.rejects(
        () =>
          app.resolver.submitProximityProof(c0.commitment.commitment_id, {
            schema_version: '1.0.0',
            commitment_id: c0.commitment.commitment_id,
            party_id: PARTY_B,
            proof_method: 'ble_qr',
            anchor_pin: anchorPin,
            verifier_pin: {
              lat: 23.7332,
              lon: 90.393,
              timestamp: '2026-12-09T10:05:30Z',
              accuracy_meters: 8,
            },
            ble_handshake_token: `ble_ch_${'f'.repeat(64)}`,
            qr_nonce: c1.commitment.ephemeral_qr_nonce,
            wifi_ip_match: null,
            evaluated_at: '2026-12-09T10:05:30Z',
          }),
        (err) =>
          err instanceof UnprocessableError && err.errorCode === 'INVALID_BLE_HANDSHAKE_TOKEN'
      );

      // Valid proximity proof succeeds and strips ephemeral_qr_nonce
      const c4 = await app.resolver.submitProximityProof(c0.commitment.commitment_id, {
        schema_version: '1.0.0',
        commitment_id: c0.commitment.commitment_id,
        party_id: PARTY_B,
        proof_method: 'ble_qr',
        anchor_pin: anchorPin,
        verifier_pin: {
          lat: 23.7332,
          lon: 90.393,
          timestamp: '2026-12-09T10:05:30Z',
          accuracy_meters: 8,
        },
        ble_handshake_token: c1.ble_challenge,
        qr_nonce: c1.commitment.ephemeral_qr_nonce,
        wifi_ip_match: null,
        evaluated_at: '2026-12-09T10:05:30Z',
      });
      assert.equal(c4.commitment.state, 'PROXIMITY_VERIFIED');
      assert.equal(c4.commitment.ephemeral_qr_nonce, null);
    } finally {
      app.close();
    }
  });

  it('H-04, H-12, H-17: defaults testClockOverride=false, freezes Phase 1 rules, and prevents orphan writes', async () => {
    const app = createApp({ useMockRecorder: true });
    try {
      assert.equal(app.resolver.testClockOverride, false);
      assert.equal(app.engine.freezeDefaultRules, true);

      const customRule = app.engine.createRule({
        rule_id: 'rule_textbook_exchange',
        vertical: 'textbook_exchange',
        rule_version_tag: '2.0.0',
        proximity_threshold_meters: 80,
        zone_a_min_meters: 1500,
        presence_timer_seconds: 300,
        arrival_window_seconds: 900,
      });

      // H-12: Non-allowlisted rule rejected with 403 RULE_NOT_ALLOWLISTED
      await assert.rejects(
        () =>
          app.resolver.createCommitment({
            party_a_id: PARTY_A,
            party_b_id: PARTY_B,
            party_a_pub_key: KEY_A,
            party_b_pub_key: KEY_B,
            vertical: 'textbook_exchange',
            rule_id: 'rule_textbook_exchange',
            rule_version_tag: '2.0.0',
            expected_rule_version: customRule.rule_version,
            scheduled_at: new Date().toISOString(),
          }),
        (err) => err instanceof ForbiddenError && err.errorCode === 'RULE_NOT_ALLOWLISTED'
      );

      // H-17: If recorder appendEvent fails, commitment row is rolled back (no orphan row)
      const origAppend = app.recorderClient.appendEvent.bind(app.recorderClient);
      app.recorderClient.appendEvent = () => {
        throw new Error('simulated recorder failure');
      };
      await assert.rejects(
        () =>
          app.resolver.createCommitment({
            commitment_id: 'cmt_orphan_check_1',
            party_a_id: PARTY_A,
            party_b_id: PARTY_B,
            party_a_pub_key: KEY_A,
            party_b_pub_key: KEY_B,
            vertical: 'textbook_exchange',
            rule_id: 'rule_textbook_exchange',
            rule_version_tag: '1.0.0',
            scheduled_at: new Date().toISOString(),
          }),
        /simulated recorder failure/
      );
      app.recorderClient.appendEvent = origAppend;
      const orphanRow = app.db
        .prepare('SELECT * FROM commitments WHERE commitment_id = ?')
        .get('cmt_orphan_check_1');
      assert.equal(orphanRow, undefined);
    } finally {
      app.close();
    }
  });

  it('H-05, H-06, H-07, H-19: LiveRecorderClient & MockRecorderClient hardening and HTTP batch/verify routes', async () => {
    // LiveRecorderClient defaults to testnet, pins pubkey, and rejects calendarUrl
    const liveDefault = new LiveRecorderClient({ dbPath: ':memory:' });
    try {
      assert.equal(liveDefault.health().ots_mode, 'testnet');
      assert.match(liveDefault.getRecorderPubKey(), /^[0-9a-f]{64}$/);
      await assert.rejects(
        () => liveDefault.runBatch({ calendarUrl: 'https://evil.example.com' }),
        (err) => err instanceof BadRequestError && err.errorCode === 'UNKNOWN_FIELD'
      );
    } finally {
      liveDefault.close();
    }

    assert.throws(
      () => new LiveRecorderClient({ dbPath: ':memory:', recorderPubKey: '0'.repeat(64) }),
      /does not match/
    );

    // MockRecorderClient: evt_<8seq>_<8hex>, server-stamped occurred_at, refuses live/testnet, real OTS v1 bytes
    const mockRec = new MockRecorderClient();
    const pastIso = '2020-01-01T00:00:00Z';
    assert.throws(
      () =>
        mockRec.appendEvent({
          commitment_id: 'cmt_mock_check_1',
          event_type: 'COMMITMENT_CREATED',
          actor_id: PARTY_A,
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          rule_version: `sha256:${'a'.repeat(64)}`,
          payload: { from_state: null, to_state: 'CREATED' },
          occurred_at: pastIso,
        }),
      (err) => err instanceof UnprocessableError && err.errorCode === 'OCCURRED_AT_OUT_OF_WINDOW'
    );

    const recentIso = new Date(Date.now() - 5000).toISOString();
    const { event, receipts } = mockRec.appendEvent({
      commitment_id: 'cmt_mock_check_1',
      event_type: 'COMMITMENT_CREATED',
      actor_id: PARTY_A,
      party_a_id: PARTY_A,
      party_b_id: PARTY_B,
      party_a_pub_key: KEY_A,
      party_b_pub_key: KEY_B,
      rule_version: `sha256:${'a'.repeat(64)}`,
      payload: { from_state: null, to_state: 'CREATED' },
      occurred_at: recentIso,
    });
    assert.match(event.event_id, /^evt_00000001_[0-9a-f]{8}$/);
    assert.equal(event.payload.occurred_at_claimed, recentIso);
    assert.notEqual(event.occurred_at, recentIso);

    assert.throws(
      () => mockRec.runBatch({ mode: 'testnet' }),
      (err) => err instanceof BadRequestError && err.errorCode === 'MOCK_CANNOT_RUN_LIVE_OTS'
    );
    assert.throws(
      () => mockRec.runBatch({ calendarUrl: 'https://evil.example.com' }),
      (err) => err instanceof BadRequestError && err.errorCode === 'UNKNOWN_FIELD'
    );

    const batch = mockRec.runBatch({ mode: 'mock_calendar' });
    const otsBytes = Buffer.from(batch.ots_anchor.ots_proof_base64, 'base64');
    const otsParsed = verifyOtsBinary(otsBytes, { expectedMerkleRoot: batch.merkle_root });
    assert.equal(otsParsed.valid, true);

    const batchedReceipts = mockRec.getEventReceipts(event.event_id);
    assert.equal(mockRec.verifyBundle(receipts, { requireBatched: true }).valid, false);
    assert.equal(mockRec.verifyBundle(batchedReceipts, { requireBatched: true }).valid, true);
    assert.equal(mockRec.verifyBundle(batchedReceipts, { requireAnchored: true }).valid, false);

    // HTTP /batches/run calendarUrl rejection, /verify?require_batched=true, /verify-anchored
    const running = await startServer({
      port: 0,
      dbPath: ':memory:',
      otsMode: 'mock_calendar',
      allowMockOts: true,
      apiKeys: {
        client: CLIENT_KEY,
        service: SERVICE_KEY,
        admin: ADMIN_KEY,
      },
    });
    try {
      const base = `http://127.0.0.1:${running.address.port}`;
      const badBatch = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/batches/run',
        { mode: 'mock_calendar', calendarUrl: 'https://evil.example.com' },
        { 'X-API-Key': ADMIN_KEY }
      );
      assert.equal(badBatch.status, 400);
      assert.equal(badBatch.body.error_code, 'UNKNOWN_FIELD');

      const cmtRes = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {
          commitment_id: 'cmt_verify_http_1',
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'textbook_exchange',
          rule_id: 'rule_textbook_exchange',
          rule_version_tag: '1.0.0',
          scheduled_at: new Date().toISOString(),
        },
        { 'X-API-Key': CLIENT_KEY }
      );
      assert.equal(cmtRes.status, 201);

      const unbatchedVerify = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/verify?require_batched=true',
        cmtRes.body.receipts,
        { 'X-API-Key': CLIENT_KEY }
      );
      assert.equal(unbatchedVerify.status, 200);
      assert.equal(unbatchedVerify.body.valid, false);

      const runOk = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/batches/run',
        { mode: 'mock_calendar' },
        { 'X-API-Key': ADMIN_KEY }
      );
      assert.equal(runOk.status, 200);

      const upgradeMock = await httpJson(
        base,
        'POST',
        `/api/v1/recorder/batches/${runOk.body.batch_id}/upgrade`,
        {},
        { 'X-API-Key': ADMIN_KEY }
      );
      assert.equal(upgradeMock.status, 400);

      const rcpts = await httpJson(
        base,
        'GET',
        `/api/v1/recorder/events/${cmtRes.body.event.event_id}/receipts`,
        undefined,
        { 'X-API-Key': CLIENT_KEY }
      );
      const anchoredVerify = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/verify-anchored',
        rcpts.body,
        { 'X-API-Key': CLIENT_KEY }
      );
      assert.equal(anchoredVerify.status, 200);
      assert.equal(anchoredVerify.body.valid, false);
    } finally {
      await running.close();
    }
  });

  it('H-10: enforces service-only HTTP /api/v1/recorder/events guards even with testClockOverride=true', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-h10-'));
    const running = await startServer({
      port: 0,
      dbPath: path.join(tmpDir, 'fair.db'),
      otsMode: 'mock_calendar',
      allowMockOts: true,
      testClockOverride: true,
      allowClientOccurredAt: true,
      allowOccurredAtSkew: true,
      apiKeys: {
        client: CLIENT_KEY,
        service: SERVICE_KEY,
        admin: ADMIN_KEY,
      },
    });
    try {
      const base = `http://127.0.0.1:${running.address.port}`;
      const nowIso = new Date().toISOString();

      const cmtRes = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {
          commitment_id: 'cmt_h10_guard_01',
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'textbook_exchange',
          rule_id: 'rule_textbook_exchange',
          rule_version_tag: '1.0.0',
          scheduled_at: nowIso,
        },
        { 'X-API-Key': CLIENT_KEY }
      );
      assert.equal(cmtRes.status, 201);
      const ruleVersion = cmtRes.body.commitment.rule_version;

      const baseEvent = {
        commitment_id: 'cmt_h10_guard_01',
        event_type: 'ANCHOR_DROPPED',
        actor_id: PARTY_A,
        party_a_id: PARTY_A,
        party_b_id: PARTY_B,
        party_a_pub_key: KEY_A,
        party_b_pub_key: KEY_B,
        rule_version: ruleVersion,
        payload: { from_state: 'CREATED', to_state: 'ANCHOR_DROPPED' },
        occurred_at: nowIso,
      };

      // system:resolver forbidden
      const sysRes = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        { ...baseEvent, actor_id: 'system:resolver' },
        { 'X-API-Key': SERVICE_KEY }
      );
      assert.equal(sysRes.status, 403);
      assert.equal(sysRes.body.error_code, 'SYSTEM_ACTOR_FORBIDDEN');

      // Missing commitment -> 404
      const missingRes = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        { ...baseEvent, commitment_id: 'cmt_missing_9999' },
        { 'X-API-Key': SERVICE_KEY }
      );
      assert.equal(missingRes.status, 404);
      assert.equal(missingRes.body.error_code, 'COMMITMENT_NOT_FOUND');

      // Stranger actor -> 403
      const strangerRes = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        { ...baseEvent, actor_id: STRANGER },
        { 'X-API-Key': SERVICE_KEY }
      );
      assert.equal(strangerRes.status, 403);
      assert.equal(strangerRes.body.error_code, 'FORBIDDEN');

      // Illegal FSM transition -> 409
      const badFsmRes = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        {
          ...baseEvent,
          event_type: 'COMMITMENT_COMPLETED',
          payload: { from_state: 'CREATED', to_state: 'COMPLETED' },
        },
        { 'X-API-Key': SERVICE_KEY }
      );
      assert.equal(badFsmRes.status, 409);
      assert.equal(badFsmRes.body.error_code, 'INVALID_STATE_TRANSITION');

      // Out-of-window occurred_at -> 422 even when testClockOverride=true
      const oldOccurredAt = '2020-01-01T00:00:00Z';
      const skewRes = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        { ...baseEvent, occurred_at: oldOccurredAt },
        { 'X-API-Key': SERVICE_KEY }
      );
      assert.equal(skewRes.status, 422);
      assert.equal(skewRes.body.error_code, 'OCCURRED_AT_OUT_OF_WINDOW');

      // Valid request within skew window succeeds and server-stamps occurred_at
      const claimedIso = new Date(Date.now() - 2000).toISOString();
      const okRes = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        { ...baseEvent, occurred_at: claimedIso },
        { 'X-API-Key': SERVICE_KEY }
      );
      assert.equal(okRes.status, 201);
      assert.equal(okRes.body.event.payload.occurred_at_claimed, claimedIso);
      assert.notEqual(okRes.body.event.occurred_at, claimedIso);
    } finally {
      await running.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
