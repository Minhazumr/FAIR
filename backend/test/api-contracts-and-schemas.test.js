'use strict';

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { startServer } = require('../src/server');
const { evaluateScoringStub } = require('../scoring');
const { assertValidSchema } = require('./helpers/schema-validator');

const PARTY_A = 'simdev_party_a_0001';
const PARTY_B = 'simdev_party_b_0002';
const KEY_A = 'a'.repeat(64);
const KEY_B = 'b'.repeat(64);
const CLIENT_API_KEY = 'test-client-key-0001';
const SERVICE_API_KEY = 'test-service-key-0001';
const ADMIN_API_KEY = 'test-admin-key-0001';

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

describe('HTTP API Contracts, Router, Recorder Adapter, and Empty Scoring Stub', () => {
  let tmpDir;
  let dbPath;
  let running;
  let baseUrl;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-backend-test-'));
    dbPath = path.join(tmpDir, 'fair.db');
    running = await startServer({
      port: 0,
      host: '127.0.0.1',
      dbPath,
      otsMode: 'mock_calendar',
      allowMockOts: true,
      allowOccurredAtSkew: true,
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

  it('GET /health returns HealthResponse with ok subsystems', async () => {
    const res = await httpJson(baseUrl, 'GET', '/health');
    assert.equal(res.status, 200);
    assert.equal(res.body.status, 'ok');
    assert.equal(res.body.service, 'fair-core');
    assert.equal(res.body.version, '1.0.0');
    assert.equal(res.body.subsystems.sqlite, 'ok');
    assert.equal(res.body.subsystems.recorder, 'ok');
    assert.equal(res.body.subsystems.ots_mode, 'mock_calendar');
  });

  it('executes full HTTP lifecycle across Engine, Resolver, Router, and Recorder endpoints', async () => {
    // 1. Engine: lookup seeded rule
    const ruleRes = await httpJson(baseUrl, 'GET', '/api/v1/engine/rules/textbook_exchange/1.0.0');
    assert.equal(ruleRes.status, 200);
    assertValidSchema(ruleRes.body, 'rule-config.schema.json');
    const ruleVersion = ruleRes.body.rule_version;

    // 2. Resolver: T0 create commitment with expected_rule_version pinning
    const c0Res = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/resolver/commitments',
      {
        commitment_id: 'cmt_http_0001',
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
    assert.equal(c0Res.status, 201);
    assertValidSchema(c0Res.body.commitment, 'commitment.schema.json');
    assertValidSchema(c0Res.body.event, 'recorder-event.schema.json');
    assertValidSchema(c0Res.body.receipts, 'receipt-proof.schema.json');

    // Router route while non-terminal -> scoring_stub is null
    const routeMid = await httpJson(
      baseUrl,
      'GET',
      '/api/v1/router/commitments/cmt_http_0001/route',
      undefined,
      CLIENT_API_KEY
    );
    assert.equal(routeMid.status, 200);
    assert.equal(routeMid.body.events.length, 1);
    assert.equal(routeMid.body.scoring_stub, null);

    // 3. Resolver: T1 drop anchor
    const anchorPin = {
      lat: 23.733,
      lon: 90.3929,
      timestamp: '2026-12-09T10:02:00Z',
      accuracy_meters: 6.5,
    };
    const c1Res = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/resolver/commitments/cmt_http_0001/anchor',
      {
        party_id: PARTY_A,
        anchor_pin: anchorPin,
        evaluated_at: '2026-12-09T10:02:00Z',
      },
      CLIENT_API_KEY
    );
    assert.equal(c1Res.status, 200);
    const qrNonce = c1Res.body.commitment.ephemeral_qr_nonce;
    const bleChallenge = c1Res.body.ble_challenge;

    // 4. Resolver: rejected proximity proof (422) does not advance state
    const badProofRes = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/resolver/commitments/cmt_http_0001/proximity-proof',
      {
        schema_version: '1.0.0',
        commitment_id: 'cmt_http_0001',
        party_id: PARTY_B,
        proof_method: 'ble_qr',
        anchor_pin: anchorPin,
        verifier_pin: {
          lat: 23.7465,
          lon: 90.3929,
          timestamp: '2026-12-09T10:03:00Z',
          accuracy_meters: 8.0,
        },
        ble_handshake_token: bleChallenge,
        qr_nonce: qrNonce,
        wifi_ip_match: null,
        evaluated_at: '2026-12-09T10:03:00Z',
      },
      CLIENT_API_KEY
    );
    assert.equal(badProofRes.status, 422);
    assert.equal(badProofRes.body.error_code, 'PROXIMITY_THRESHOLD_EXCEEDED');

    // 5. Resolver: T4 valid proximity proof
    const c4Res = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/resolver/commitments/cmt_http_0001/proximity-proof',
      {
        schema_version: '1.0.0',
        commitment_id: 'cmt_http_0001',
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
    assert.equal(c4Res.status, 200);
    assert.equal(c4Res.body.commitment.state, 'PROXIMITY_VERIFIED');

    // 6. Resolver: T9 complete
    const c9Res = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/resolver/commitments/cmt_http_0001/resolve',
      {
        actor_id: PARTY_A,
        resolution_action: 'complete',
        evaluated_at: '2026-12-09T10:05:45Z',
      },
      CLIENT_API_KEY
    );
    assert.equal(c9Res.status, 200);
    assert.equal(c9Res.body.commitment.state, 'COMPLETED');
    assert.equal(c9Res.body.commitment.vertical_outcome, 'TEXTBOOK_EXCHANGED');

    // 7. Recorder Adapter: run batch, fetch receipts & batch, verify bundle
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

    const getBatchRes = await httpJson(
      baseUrl,
      'GET',
      `/api/v1/recorder/batches/${batchRes.body.batch_id}`,
      undefined,
      CLIENT_API_KEY
    );
    assert.equal(getBatchRes.status, 200);
    assert.equal(getBatchRes.body.merkle_root, batchRes.body.merkle_root);

    const receiptsRes = await httpJson(
      baseUrl,
      'GET',
      `/api/v1/recorder/events/${c9Res.body.event.event_id}/receipts`,
      undefined,
      CLIENT_API_KEY
    );
    assert.equal(receiptsRes.status, 200);
    assertValidSchema(receiptsRes.body, 'receipt-proof.schema.json');
    assert.ok(receiptsRes.body.merkle_proof !== null);
    assert.ok(receiptsRes.body.ots_anchor !== null);

    const verifyOk = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/recorder/verify',
      receiptsRes.body,
      CLIENT_API_KEY
    );
    assert.equal(verifyOk.status, 200);
    assert.deepEqual(verifyOk.body, {
      valid: true,
      party_a_signature_valid: true,
      party_b_signature_valid: true,
      merkle_proof_valid: true,
      ots_anchor_valid: true,
      errors: [],
    });

    // Tampered signature must fail verification
    const tampered = structuredClone(receiptsRes.body);
    tampered.party_a_receipt.signature = '0'.repeat(128);
    const verifyBad = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/recorder/verify',
      tampered,
      CLIENT_API_KEY
    );
    assert.equal(verifyBad.status, 200);
    assert.equal(verifyBad.body.valid, false);
    assert.equal(verifyBad.body.party_a_signature_valid, false);

    // 8. Router: party commitments & commitment route
    const partyRes = await httpJson(
      baseUrl,
      'GET',
      `/api/v1/router/parties/${PARTY_B}/commitments?vertical=textbook_exchange&state=COMPLETED`,
      undefined,
      CLIENT_API_KEY
    );
    assert.equal(partyRes.status, 200);
    assert.equal(partyRes.body.party_id, PARTY_B);
    assert.equal(partyRes.body.total_commitments, 1);
    assert.equal(partyRes.body.scoring_status, 'unimplemented_stub');

    const routeDone = await httpJson(
      baseUrl,
      'GET',
      '/api/v1/router/commitments/cmt_http_0001/route',
      undefined,
      CLIENT_API_KEY
    );
    assert.equal(routeDone.status, 200);
    assert.equal(routeDone.body.events.length, 4);
    assert.equal(routeDone.body.scoring_stub.status, 'unimplemented_stub');
    assert.equal(routeDone.body.scoring_stub.activity_points_delta, null);
    assert.equal(routeDone.body.scoring_stub.fairness_points_delta, null);
    assertValidSchema(routeDone.body.scoring_stub, 'scoring-stub.schema.json', 'ScoringOutput');

    // 9. GET commitment by ID & malformed JSON 400
    const getCmt = await httpJson(
      baseUrl,
      'GET',
      '/api/v1/resolver/commitments/cmt_http_0001',
      undefined,
      CLIENT_API_KEY
    );
    assert.equal(getCmt.status, 200);
    assert.equal(getCmt.body.commitment_id, 'cmt_http_0001');

    const badJsonRes = await fetch(`${baseUrl}/api/v1/engine/rules`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': ADMIN_API_KEY,
      },
      body: '{bad json',
    });
    assert.equal(badJsonRes.status, 400);
  });

  it('enforces empty scoring module stub invariant (zero scoring math or deltas)', () => {
    const out = evaluateScoringStub({
      schema_version: '1.0.0',
      commitment_id: 'cmt_textbook_0001',
      party_id: PARTY_A,
      vertical: 'textbook_exchange',
      terminal_state: 'COMPLETED',
      rule_version: `sha256:${'d'.repeat(64)}`,
      occurred_at: '2026-12-09T10:05:45Z',
    });

    assert.deepEqual(out, {
      schema_version: '1.0.0',
      commitment_id: 'cmt_textbook_0001',
      party_id: PARTY_A,
      activity_points_delta: null,
      fairness_points_delta: null,
      status: 'unimplemented_stub',
      evaluated_at: '2026-12-09T10:05:45Z',
    });
    assertValidSchema(out, 'scoring-stub.schema.json', 'ScoringOutput');

    const scoringSource = fs.readFileSync(
      path.resolve(__dirname, '../scoring/index.js'),
      'utf8'
    );
    assert.ok(!/Math\./.test(scoringSource), 'scoring/index.js must not contain Math calls');
    assert.ok(!/\bdecay\b|\btier\b|\bpairwise\b/i.test(scoringSource.replace(/\*[\s\S]*?\*\//g, '')), 'scoring/index.js code must not contain scoring formulas');
  });
});
