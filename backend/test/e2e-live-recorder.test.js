'use strict';

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { startServer } = require('../src/server');
const { LiveRecorderClient } = require('../src/recorder-adapter/live-recorder-client');
const { verifyReceiptBundle, verifyOtsBinary } = require('../../recorder/src');
const { assertValidSchema } = require('./helpers/schema-validator');

const PARTY_A = 'simdev_party_a_0001';
const PARTY_B = 'simdev_party_b_0002';
const KEY_A = 'a'.repeat(64);
const KEY_B = 'b'.repeat(64);
const CLIENT_API_KEY = 'e2e-client-key-0001';
const SERVICE_API_KEY = 'e2e-service-key-0001';
const ADMIN_API_KEY = 'e2e-admin-key-0001';

async function httpJson(baseUrl, method, urlPath, body, apiKey) {
  const headers = {};
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (apiKey) {
    headers['X-API-Key'] = apiKey;
  }
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  return {
    status: res.status,
    body: text ? JSON.parse(text) : null,
  };
}

describe('Stage 2 E2E Integration (Backend + Live Recorder)', () => {
  let tmpDir;
  let dbPath;
  let recorderDbPath;
  let otsDir;
  let running;
  let baseUrl;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-e2e-live-'));
    dbPath = path.join(tmpDir, 'fair.db');
    recorderDbPath = path.join(tmpDir, 'recorder.db');
    otsDir = path.join(tmpDir, 'ots');

    running = await startServer({
      port: 0,
      host: '127.0.0.1',
      dbPath,
      recorderDbPath,
      otsDir,
      otsMode: 'mock_calendar',
      allowMockOts: true,
      allowOccurredAtSkew: true,
      batchIntervalSeconds: 3600,
      testClockOverride: true,
      apiKeys: {
        client: CLIENT_API_KEY,
        service: SERVICE_API_KEY,
        admin: ADMIN_API_KEY,
      },
    });
    baseUrl = `http://127.0.0.1:${running.address.port}`;
  });

  afterEach(async () => {
    if (running) {
      await running.close();
      running = null;
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('wires LiveRecorderClient by default and executes full T0->T1->T4->T9 flow with receipts, Merkle batch, and .ots file', async () => {
    assert.ok(
      running.app.recorderClient instanceof LiveRecorderClient,
      'Default server must wire LiveRecorderClient'
    );

    // 0. Health check reflects live recorder status and ots_mode
    const healthRes = await httpJson(baseUrl, 'GET', '/health');
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.body.status, 'ok');
    assert.equal(healthRes.body.subsystems.sqlite, 'ok');
    assert.equal(healthRes.body.subsystems.recorder, 'ok');
    assert.equal(healthRes.body.subsystems.ots_mode, 'mock_calendar');

    // Fetch canonical rule_version from Engine
    const ruleRes = await httpJson(baseUrl, 'GET', '/api/v1/engine/rules/textbook_exchange/1.0.0');
    assert.equal(ruleRes.status, 200);
    const ruleVersion = ruleRes.body.rule_version;

    // 1. T0: Create commitment with pinned rule_version
    const t0Res = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/resolver/commitments',
      {
        commitment_id: 'cmt_e2e_live_0001',
        party_a_id: PARTY_A,
        party_b_id: PARTY_B,
        party_a_pub_key: KEY_A,
        party_b_pub_key: KEY_B,
        vertical: 'textbook_exchange',
        rule_id: 'rule_textbook_exchange',
        rule_version_tag: '1.0.0',
        expected_rule_version: ruleVersion,
        scheduled_at: '2026-12-09T10:00:00Z',
        meeting_point_hint: { lat: 23.733, lon: 90.3929, label: 'Central Library Gate' },
      },
      CLIENT_API_KEY
    );
    assert.equal(t0Res.status, 201);
    assert.equal(t0Res.body.commitment.state, 'CREATED');
    assert.equal(t0Res.body.commitment.rule_version, ruleVersion);

    // 2. T1: Drop anchor
    const anchorPin = {
      lat: 23.733,
      lon: 90.3929,
      timestamp: '2026-12-09T10:02:00Z',
      accuracy_meters: 6.5,
    };
    const t1Res = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/resolver/commitments/cmt_e2e_live_0001/anchor',
      {
        party_id: PARTY_A,
        anchor_pin: anchorPin,
        evaluated_at: '2026-12-09T10:02:00Z',
      },
      CLIENT_API_KEY
    );
    assert.equal(t1Res.status, 200);
    assert.equal(t1Res.body.commitment.state, 'ANCHOR_DROPPED');
    const qrNonce = t1Res.body.commitment.ephemeral_qr_nonce;
    const bleChallenge = t1Res.body.ble_challenge;

    // 3. T4: Proximity proof
    const t4Res = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/resolver/commitments/cmt_e2e_live_0001/proximity-proof',
      {
        schema_version: '1.0.0',
        commitment_id: 'cmt_e2e_live_0001',
        party_id: PARTY_B,
        proof_method: 'ble_qr',
        anchor_pin: anchorPin,
        verifier_pin: {
          lat: 23.7332,
          lon: 90.393,
          timestamp: '2026-12-09T10:05:30Z',
          accuracy_meters: 8.0,
        },
        ble_handshake_token: bleChallenge,
        qr_nonce: qrNonce,
        wifi_ip_match: null,
        evaluated_at: '2026-12-09T10:05:30Z',
      },
      CLIENT_API_KEY
    );
    assert.equal(t4Res.status, 200);
    assert.equal(t4Res.body.commitment.state, 'PROXIMITY_VERIFIED');

    // 4. T9: Resolve -> COMPLETED
    const t9Res = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/resolver/commitments/cmt_e2e_live_0001/resolve',
      {
        actor_id: PARTY_A,
        resolution_action: 'complete',
        evaluated_at: '2026-12-09T10:05:45Z',
      },
      CLIENT_API_KEY
    );
    assert.equal(t9Res.status, 200);
    assert.equal(t9Res.body.commitment.state, 'COMPLETED');
    assert.equal(t9Res.body.commitment.vertical_outcome, 'TEXTBOOK_EXCHANGED');

    // 5. Verify dual-party Ed25519 signed receipts returned at EVERY transition
    const transitionResponses = [t0Res.body, t1Res.body, t4Res.body, t9Res.body];
    for (const tr of transitionResponses) {
      assertValidSchema(tr.event, 'recorder-event.schema.json');
      assertValidSchema(tr.receipts, 'receipt-proof.schema.json');

      // Direct verification via recorder-dev's verifyReceiptBundle
      const directVerify = verifyReceiptBundle(tr.receipts);
      assert.equal(directVerify.valid, true);
      assert.equal(directVerify.party_a_signature_valid, true);
      assert.equal(directVerify.party_b_signature_valid, true);

      // HTTP verification via POST /api/v1/recorder/verify
      const httpVerify = await httpJson(
        baseUrl,
        'POST',
        '/api/v1/recorder/verify',
        tr.receipts,
        CLIENT_API_KEY
      );
      assert.equal(httpVerify.status, 200);
      assert.equal(httpVerify.body.valid, true);
      assert.equal(httpVerify.body.party_a_signature_valid, true);
      assert.equal(httpVerify.body.party_b_signature_valid, true);
    }

    // 6. Run Merkle batch -> produces Merkle root + mock_calendar OTS artifact + .ots file
    const batchRes = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/recorder/batches/run',
      { mode: 'mock_calendar' },
      ADMIN_API_KEY
    );
    assert.equal(batchRes.status, 200);
    assert.equal(batchRes.body.status, 'batched');
    assert.equal(batchRes.body.event_count, 4);
    assert.equal(batchRes.body.start_seq, 1);
    assert.equal(batchRes.body.end_seq, 4);
    assert.match(batchRes.body.merkle_root, /^sha256:[0-9a-f]{64}$/);
    assert.equal(batchRes.body.ots_anchor.mode, 'mock_calendar');
    assert.equal(batchRes.body.ots_anchor.status, 'mock_anchored');

    const otsFilePath = path.join(otsDir, `${batchRes.body.batch_id}.ots`);
    assert.equal(fs.existsSync(otsFilePath), true, `Expected .ots file at ${otsFilePath}`);
    const otsCheck = verifyOtsBinary(fs.readFileSync(otsFilePath), {
      expectedMerkleRoot: batchRes.body.merkle_root,
    });
    assert.equal(otsCheck.valid, true);

    // 7. Fetch receipts after batching -> merkle_proof & ots_anchor populated and verified
    for (const tr of transitionResponses) {
      const rcptRes = await httpJson(
        baseUrl,
        'GET',
        `/api/v1/recorder/events/${tr.event.event_id}/receipts`,
        undefined,
        CLIENT_API_KEY
      );
      assert.equal(rcptRes.status, 200);
      assertValidSchema(rcptRes.body, 'receipt-proof.schema.json');
      assert.ok(rcptRes.body.merkle_proof !== null);
      assert.ok(rcptRes.body.ots_anchor !== null);

      const directVerifyBatched = verifyReceiptBundle(rcptRes.body, { requireBatched: true });
      assert.equal(directVerifyBatched.valid, true);
      assert.equal(directVerifyBatched.merkle_proof_valid, true);
      assert.equal(directVerifyBatched.ots_anchor_valid, true);

      const httpVerifyBatched = await httpJson(
        baseUrl,
        'POST',
        '/api/v1/recorder/verify',
        rcptRes.body,
        CLIENT_API_KEY
      );
      assert.equal(httpVerifyBatched.status, 200);
      assert.deepEqual(httpVerifyBatched.body, {
        valid: true,
        party_a_signature_valid: true,
        party_b_signature_valid: true,
        merkle_proof_valid: true,
        ots_anchor_valid: true,
        errors: [],
      });
    }

    // 8. Router commitment route returns full commitment + 4 events + unimplemented scoring stub
    const routeRes = await httpJson(
      baseUrl,
      'GET',
      '/api/v1/router/commitments/cmt_e2e_live_0001/route',
      undefined,
      CLIENT_API_KEY
    );
    assert.equal(routeRes.status, 200);
    assert.equal(routeRes.body.commitment.commitment_id, 'cmt_e2e_live_0001');
    assert.equal(routeRes.body.commitment.state, 'COMPLETED');
    assert.equal(routeRes.body.events.length, 4);
    assert.deepEqual(
      routeRes.body.events.map((e) => e.event_type),
      ['COMMITMENT_CREATED', 'ANCHOR_DROPPED', 'PROXIMITY_VERIFIED', 'COMMITMENT_COMPLETED']
    );
    assert.equal(routeRes.body.scoring_stub.status, 'unimplemented_stub');
    assert.equal(routeRes.body.scoring_stub.activity_points_delta, null);
    assert.equal(routeRes.body.scoring_stub.fairness_points_delta, null);
    assertValidSchema(routeRes.body.scoring_stub, 'scoring-stub.schema.json', 'ScoringOutput');

    // 9. Verify underlying Recorder hash chain integrity
    const chainCheck = running.app.recorderClient.recorder.verifyChain();
    assert.equal(chainCheck.valid, true);
    assert.equal(chainCheck.checked_count, 4);
  });
});
