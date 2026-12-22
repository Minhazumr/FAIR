'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { startServer } = require('../src/server');
const { MockRecorderClient } = require('../src/recorder-adapter/mock-recorder-client');
const { BadRequestError, UnprocessableError } = require('../src/common/errors');
const { assertValidSchema } = require('./helpers/schema-validator');
const {
  generateEd25519KeyPair,
  signPartyReceipt,
  verifyReceiptBundle,
  canonicalizeJson,
  sha256Prefixed,
} = require('../../recorder/src');

const PARTY_A = 'simdev_party_a_0001';
const PARTY_B = 'simdev_party_b_0002';
const STRANGER = 'simdev_stranger_9999';
const KEY_A = 'a'.repeat(64);
const KEY_B = 'b'.repeat(64);

const CLIENT_KEY = 'adv-client-key-0001';
const SERVICE_KEY = 'adv-service-key-0001';
const ADMIN_KEY = 'adv-admin-key-0001';

const API_KEYS = {
  client: CLIENT_KEY,
  service: SERVICE_KEY,
  admin: ADMIN_KEY,
};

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

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('Adversarial Security Hardening Suite (HTTP & Adapter)', () => {
  it('H-01: enforces 401 fail-closed auth, role RBAC (403), 429 rate-limit with Retry-After, and 127.0.0.1 default HOST', async () => {
    const prevHost = process.env.HOST;
    delete process.env.HOST;
    const srv = await startServer({
      port: 0,
      dbPath: ':memory:',
      apiKeys: API_KEYS,
      rateLimitMax: 25,
      rateLimitWindowMs: 60000,
    });
    try {
      assert.equal(srv.address.address, '127.0.0.1');
      const base = `http://127.0.0.1:${srv.address.port}`;

      // Every protected endpoint must reject unauthenticated callers with 401
      const unauthTargets = [
        ['POST', '/api/v1/resolver/commitments', {}],
        ['POST', '/api/v1/resolver/commitments/cmt_adv_0001/anchor', {}],
        ['POST', '/api/v1/resolver/commitments/cmt_adv_0001/proximity-proof', {}],
        ['POST', '/api/v1/resolver/commitments/cmt_adv_0001/resolve', {}],
        ['POST', '/api/v1/resolver/commitments/cmt_adv_0001/cancel', {}],
        ['POST', '/api/v1/engine/rules', {}],
        ['POST', '/api/v1/recorder/events', {}],
        ['POST', '/api/v1/recorder/batches/run', {}],
        ['POST', '/api/v1/recorder/verify', {}],
        ['GET', `/api/v1/router/parties/${PARTY_A}/commitments`, undefined],
        ['GET', '/api/v1/router/commitments/cmt_adv_0001/route', undefined],
        ['GET', '/api/v1/resolver/commitments/cmt_adv_0001', undefined],
      ];

      for (const [method, urlPath, body] of unauthTargets) {
        const res = await httpJson(base, method, urlPath, body);
        assert.equal(res.status, 401, `${method} ${urlPath} without key should be 401`);
        assert.equal(res.body.error_code, 'UNAUTHORIZED');
      }

      // Bogus API key also rejected with 401
      const badKey = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {},
        { 'X-API-Key': 'wrong-attacker-key' }
      );
      assert.equal(badKey.status, 401);
      assert.equal(badKey.body.error_code, 'UNAUTHORIZED');

      // client key rejected with 403 on admin/service endpoints
      for (const urlPath of [
        '/api/v1/engine/rules',
        '/api/v1/recorder/events',
        '/api/v1/recorder/batches/run',
      ]) {
        const res = await httpJson(base, 'POST', urlPath, {}, { 'X-API-Key': CLIENT_KEY });
        assert.equal(res.status, 403, `client key on POST ${urlPath} must be 403`);
        assert.equal(res.body.error_code, 'FORBIDDEN');
      }

      // admin key rejected with 403 on internal/service-only POST /api/v1/recorder/events
      const adminEvents = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        {},
        { 'X-API-Key': ADMIN_KEY }
      );
      assert.equal(adminEvents.status, 403);
      assert.equal(adminEvents.body.error_code, 'FORBIDDEN');

      // Exhaust remaining rate limit budget -> 429 RATE_LIMIT_EXCEEDED + Retry-After
      let rateLimited = null;
      for (let i = 0; i < 30; i += 1) {
        const r = await httpJson(base, 'GET', '/health');
        if (r.status === 429) {
          rateLimited = r;
          break;
        }
      }
      assert.ok(rateLimited, 'Expected rate limiter to trigger 429');
      assert.equal(rateLimited.status, 429);
      assert.equal(rateLimited.body.error_code, 'RATE_LIMIT_EXCEEDED');
      assert.ok(Number(rateLimited.headers.get('retry-after')) >= 1);
    } finally {
      await srv.close();
      if (prevHost !== undefined) {
        process.env.HOST = prevHost;
      }
    }
  });

  it('H-03: blocks forged coords, bad accuracy, outside radius, skew window, leaked nonce, replayed proof/BLE token, and dead verifier_signature', async () => {
    const tmpDir = makeTempDir('fair-adv-h03-');
    const srv = await startServer({
      port: 0,
      dbPath: path.join(tmpDir, 'fair.db'),
      apiKeys: API_KEYS,
      rateLimitMax: 200,
    });
    try {
      const base = `http://127.0.0.1:${srv.address.port}`;
      const clientHeaders = { 'X-API-Key': CLIENT_KEY };
      const nowIso = new Date().toISOString();

      // Create commitment 1 and commitment 2 under default production settings
      const c1Res = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {
          commitment_id: 'cmt_adv_h03_0001',
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'textbook_exchange',
          rule_id: 'rule_textbook_exchange',
          rule_version_tag: '1.0.0',
          scheduled_at: nowIso,
          meeting_point_hint: { lat: 23.733, lon: 90.3929, label: 'TSC Dhaka' },
        },
        clientHeaders
      );
      assert.equal(c1Res.status, 201);
      assert.equal(c1Res.body.commitment.ephemeral_qr_nonce, null);

      const c2Res = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {
          commitment_id: 'cmt_adv_h03_0002',
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'textbook_exchange',
          rule_id: 'rule_textbook_exchange',
          rule_version_tag: '1.0.0',
          scheduled_at: nowIso,
          meeting_point_hint: { lat: 23.733, lon: 90.3929, label: 'TSC Dhaka' },
        },
        clientHeaders
      );
      assert.equal(c2Res.status, 201);

      // Anchor with accuracy_meters: 9999 -> 422 ACCURACY_CEILING_EXCEEDED
      const badAccAnchor = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0001/anchor',
        {
          party_id: PARTY_A,
          anchor_pin: { lat: 23.733, lon: 90.3929, timestamp: nowIso, accuracy_meters: 9999 },
        },
        clientHeaders
      );
      assert.equal(badAccAnchor.status, 422);
      assert.equal(badAccAnchor.body.error_code, 'ACCURACY_CEILING_EXCEEDED');

      // Anchor dropped > zone_a_min_meters (1000m) from meeting_point_hint -> 422 ANCHOR_OUTSIDE_MEETING_RADIUS
      const farAnchor = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0001/anchor',
        {
          party_id: PARTY_A,
          anchor_pin: { lat: 23.75, lon: 90.3929, timestamp: nowIso, accuracy_meters: 5 },
        },
        clientHeaders
      );
      assert.equal(farAnchor.status, 422);
      assert.equal(farAnchor.body.error_code, 'ANCHOR_OUTSIDE_MEETING_RADIUS');

      // Anchor pin timestamp 1h in future or 2020 -> 422 PIN_TIMESTAMP_OUT_OF_WINDOW
      const futureTs = new Date(Date.now() + 3600 * 1000).toISOString();
      for (const badTs of [futureTs, '2020-01-01T00:00:00Z']) {
        const skewAnchor = await httpJson(
          base,
          'POST',
          '/api/v1/resolver/commitments/cmt_adv_h03_0001/anchor',
          {
            party_id: PARTY_A,
            anchor_pin: { lat: 23.733, lon: 90.3929, timestamp: badTs, accuracy_meters: 5 },
          },
          clientHeaders
        );
        assert.equal(skewAnchor.status, 422);
        assert.equal(skewAnchor.body.error_code, 'PIN_TIMESTAMP_OUT_OF_WINDOW');
      }

      // Valid dropAnchor on cmt1 and cmt2
      const anchorPin1 = { lat: 23.733, lon: 90.3929, timestamp: new Date().toISOString(), accuracy_meters: 5 };
      const anchor1Res = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0001/anchor',
        { party_id: PARTY_A, anchor_pin: anchorPin1 },
        clientHeaders
      );
      assert.equal(anchor1Res.status, 200);
      const qr1 = anchor1Res.body.commitment.ephemeral_qr_nonce;
      const ble1 = anchor1Res.body.ble_challenge;
      assert.ok(qr1 && qr1.startsWith('qr_'));
      assert.match(ble1, /^ble_ch_[0-9a-f]{64}$/);

      const anchorPin2 = { lat: 23.733, lon: 90.3929, timestamp: new Date().toISOString(), accuracy_meters: 5 };
      const anchor2Res = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0002/anchor',
        { party_id: PARTY_A, anchor_pin: anchorPin2 },
        clientHeaders
      );
      assert.equal(anchor2Res.status, 200);
      const qr2 = anchor2Res.body.commitment.ephemeral_qr_nonce;
      const ble2 = anchor2Res.body.ble_challenge;

      // Nonce must NEVER be leaked on GET resolver or GET router endpoints
      const getC1 = await httpJson(base, 'GET', '/api/v1/resolver/commitments/cmt_adv_h03_0001', undefined, clientHeaders);
      assert.equal(getC1.status, 200);
      assert.equal(getC1.body.ephemeral_qr_nonce, null);

      const routeC1 = await httpJson(base, 'GET', '/api/v1/router/commitments/cmt_adv_h03_0001/route', undefined, clientHeaders);
      assert.equal(routeC1.status, 200);
      assert.equal(routeC1.body.commitment.ephemeral_qr_nonce, null);
      const initialEventCount = routeC1.body.events.length;

      // Third party / blind guess of nonce cannot succeed
      const guessRes = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0001/proximity-proof',
        {
          schema_version: '1.0.0',
          commitment_id: 'cmt_adv_h03_0001',
          party_id: PARTY_B,
          proof_method: 'ble_qr',
          anchor_pin: anchorPin1,
          verifier_pin: { lat: 23.7331, lon: 90.3929, timestamp: new Date().toISOString(), accuracy_meters: 5 },
          ble_handshake_token: ble1,
          qr_nonce: 'qr_guessed_000000000000',
          wifi_ip_match: null,
        },
        clientHeaders
      );
      assert.equal(guessRes.status, 422);
      assert.equal(guessRes.body.error_code, 'INVALID_QR_NONCE');

      // Forged coordinates 10 km away -> 422 PROXIMITY_THRESHOLD_EXCEEDED and no state advance
      const farVerifierRes = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0001/proximity-proof',
        {
          schema_version: '1.0.0',
          commitment_id: 'cmt_adv_h03_0001',
          party_id: PARTY_B,
          proof_method: 'ble_qr',
          anchor_pin: anchorPin1,
          verifier_pin: { lat: 23.823, lon: 90.3929, timestamp: new Date().toISOString(), accuracy_meters: 5 },
          ble_handshake_token: ble1,
          qr_nonce: qr1,
          wifi_ip_match: null,
        },
        clientHeaders
      );
      assert.equal(farVerifierRes.status, 422);
      assert.equal(farVerifierRes.body.error_code, 'PROXIMITY_THRESHOLD_EXCEEDED');
      const afterFarRoute = await httpJson(base, 'GET', '/api/v1/router/commitments/cmt_adv_h03_0001/route', undefined, clientHeaders);
      assert.equal(afterFarRoute.body.commitment.state, 'ANCHOR_DROPPED');
      assert.equal(afterFarRoute.body.events.length, initialEventCount);

      // Verifier pin with accuracy_meters: 9999 -> 422 ACCURACY_CEILING_EXCEEDED
      const badAccVerifier = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0001/proximity-proof',
        {
          schema_version: '1.0.0',
          commitment_id: 'cmt_adv_h03_0001',
          party_id: PARTY_B,
          proof_method: 'ble_qr',
          anchor_pin: anchorPin1,
          verifier_pin: { lat: 23.7331, lon: 90.3929, timestamp: new Date().toISOString(), accuracy_meters: 9999 },
          ble_handshake_token: ble1,
          qr_nonce: qr1,
          wifi_ip_match: null,
        },
        clientHeaders
      );
      assert.equal(badAccVerifier.status, 422);
      assert.equal(badAccVerifier.body.error_code, 'ACCURACY_CEILING_EXCEEDED');

      // Verifier pin timestamp outside skew window (1h future and 2020) -> 422 PIN_TIMESTAMP_OUT_OF_WINDOW
      for (const badTs of [new Date(Date.now() + 3600 * 1000).toISOString(), '2020-01-01T00:00:00Z']) {
        const skewVerifier = await httpJson(
          base,
          'POST',
          '/api/v1/resolver/commitments/cmt_adv_h03_0001/proximity-proof',
          {
            schema_version: '1.0.0',
            commitment_id: 'cmt_adv_h03_0001',
            party_id: PARTY_B,
            proof_method: 'ble_qr',
            anchor_pin: anchorPin1,
            verifier_pin: { lat: 23.7331, lon: 90.3929, timestamp: badTs, accuracy_meters: 5 },
            ble_handshake_token: ble1,
            qr_nonce: qr1,
            wifi_ip_match: null,
          },
          clientHeaders
        );
        assert.equal(skewVerifier.status, 422);
        assert.equal(skewVerifier.body.error_code, 'PIN_TIMESTAMP_OUT_OF_WINDOW');
      }

      // Invented BLE token fails -> 422 INVALID_BLE_HANDSHAKE_TOKEN
      const inventedBleRes = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0001/proximity-proof',
        {
          schema_version: '1.0.0',
          commitment_id: 'cmt_adv_h03_0001',
          party_id: PARTY_B,
          proof_method: 'ble_qr',
          anchor_pin: anchorPin1,
          verifier_pin: { lat: 23.7331, lon: 90.3929, timestamp: new Date().toISOString(), accuracy_meters: 5 },
          ble_handshake_token: 'totally_invented_ble_token_1234567890',
          qr_nonce: qr1,
          wifi_ip_match: null,
        },
        clientHeaders
      );
      assert.equal(inventedBleRes.status, 422);
      assert.equal(inventedBleRes.body.error_code, 'INVALID_BLE_HANDSHAKE_TOKEN');

      // Legacy dead field verifier_signature rejected with 400 UNKNOWN_FIELD AND rejected by JSON schema
      const legacyProofPayload = {
        schema_version: '1.0.0',
        commitment_id: 'cmt_adv_h03_0001',
        party_id: PARTY_B,
        proof_method: 'ble_qr',
        anchor_pin: anchorPin1,
        verifier_pin: { lat: 23.7331, lon: 90.3929, timestamp: new Date().toISOString(), accuracy_meters: 5 },
        ble_handshake_token: ble1,
        qr_nonce: qr1,
        wifi_ip_match: null,
        verifier_signature: 'c'.repeat(128),
      };
      assert.throws(
        () => assertValidSchema(legacyProofPayload, 'proximity-proof.schema.json'),
        /unexpected property 'verifier_signature'/
      );
      const legacyRes = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0001/proximity-proof',
        legacyProofPayload,
        clientHeaders
      );
      assert.equal(legacyRes.status, 400);
      assert.equal(legacyRes.body.error_code, 'UNKNOWN_FIELD');

      // Valid proximity proof on cmt1 succeeds
      const validProof1 = {
        schema_version: '1.0.0',
        commitment_id: 'cmt_adv_h03_0001',
        party_id: PARTY_B,
        proof_method: 'ble_qr',
        anchor_pin: anchorPin1,
        verifier_pin: { lat: 23.7331, lon: 90.3929, timestamp: new Date().toISOString(), accuracy_meters: 5 },
        ble_handshake_token: ble1,
        qr_nonce: qr1,
        wifi_ip_match: null,
      };
      const ok1 = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0001/proximity-proof',
        validProof1,
        clientHeaders
      );
      assert.equal(ok1.status, 200);
      assert.equal(ok1.body.commitment.state, 'PROXIMITY_VERIFIED');
      assert.equal(ok1.body.commitment.ephemeral_qr_nonce, null);

      const countAfterOk1 = (
        await httpJson(base, 'GET', '/api/v1/router/commitments/cmt_adv_h03_0001/route', undefined, clientHeaders)
      ).body.events.length;

      // Replay valid proof on cmt1 -> 409 INVALID_STATE_TRANSITION and no extra event
      const replaySame = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0001/proximity-proof',
        validProof1,
        clientHeaders
      );
      assert.equal(replaySame.status, 409);
      assert.equal(replaySame.body.error_code, 'INVALID_STATE_TRANSITION');
      const countAfterReplay = (
        await httpJson(base, 'GET', '/api/v1/router/commitments/cmt_adv_h03_0001/route', undefined, clientHeaders)
      ).body.events.length;
      assert.equal(countAfterReplay, countAfterOk1);

      // Replay cmt1 proof directly against cmt2 -> 400 COMMITMENT_ID_MISMATCH
      const replayCrossId = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0002/proximity-proof',
        validProof1,
        clientHeaders
      );
      assert.equal(replayCrossId.status, 400);
      assert.equal(replayCrossId.body.error_code, 'COMMITMENT_ID_MISMATCH');

      // Reuse cmt1 qr_nonce + ble1 on cmt2 -> 422 INVALID_QR_NONCE
      const reuseNonce = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0002/proximity-proof',
        {
          ...validProof1,
          commitment_id: 'cmt_adv_h03_0002',
          anchor_pin: anchorPin2,
        },
        clientHeaders
      );
      assert.equal(reuseNonce.status, 422);
      assert.equal(reuseNonce.body.error_code, 'INVALID_QR_NONCE');

      // Forged BLE token from cmt1 paired with cmt2's qr_nonce -> 422 INVALID_BLE_HANDSHAKE_TOKEN
      const crossBle = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0002/proximity-proof',
        {
          ...validProof1,
          commitment_id: 'cmt_adv_h03_0002',
          anchor_pin: anchorPin2,
          qr_nonce: qr2,
          ble_handshake_token: ble1,
        },
        clientHeaders
      );
      assert.equal(crossBle.status, 422);
      assert.equal(crossBle.body.error_code, 'INVALID_BLE_HANDSHAKE_TOKEN');

      // Valid server-issued ble2 for cmt2 succeeds
      const ok2 = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h03_0002/proximity-proof',
        {
          ...validProof1,
          commitment_id: 'cmt_adv_h03_0002',
          anchor_pin: anchorPin2,
          qr_nonce: qr2,
          ble_handshake_token: ble2,
        },
        clientHeaders
      );
      assert.equal(ok2.status, 200);
      assert.equal(ok2.body.commitment.state, 'PROXIMITY_VERIFIED');
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-04 & Wrong-Party Acting: blocks forged evaluated_at clock overrides, out-of-order transitions, and unauthorized party actions', async () => {
    const tmpDir = makeTempDir('fair-adv-h04-');
    const srv = await startServer({
      port: 0,
      dbPath: path.join(tmpDir, 'fair.db'),
      apiKeys: API_KEYS,
      rateLimitMax: 200,
    });
    try {
      const base = `http://127.0.0.1:${srv.address.port}`;
      const clientHeaders = { 'X-API-Key': CLIENT_KEY };
      const nowIso = new Date().toISOString();

      await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {
          commitment_id: 'cmt_adv_h04_0001',
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'textbook_exchange',
          rule_id: 'rule_textbook_exchange',
          rule_version_tag: '1.0.0',
          scheduled_at: nowIso,
        },
        clientHeaders
      );

      // Forged future clock in CREATED attempting premature EXPIRED -> 409
      const prematureExpire = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h04_0001/resolve',
        {
          actor_id: PARTY_A,
          resolution_action: 'check_timeout',
          evaluated_at: '2099-01-01T00:00:00Z',
        },
        clientHeaders
      );
      assert.equal(prematureExpire.status, 409);
      assert.equal(prematureExpire.body.error_code, 'INVALID_STATE_TRANSITION');

      // Forged future clock in CREATED attempting complete before anchor -> 409
      const prematureComplete = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h04_0001/resolve',
        {
          actor_id: PARTY_A,
          resolution_action: 'complete',
          evaluated_at: '2099-01-01T00:00:00Z',
        },
        clientHeaders
      );
      assert.equal(prematureComplete.status, 409);
      assert.equal(prematureComplete.body.error_code, 'INVALID_STATE_TRANSITION');

      // Non-party stranger attempting anchor, cancel, proximity-proof, resolve -> 403
      const strangerAnchor = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h04_0001/anchor',
        {
          party_id: STRANGER,
          anchor_pin: { lat: 23.733, lon: 90.3929, timestamp: nowIso, accuracy_meters: 5 },
        },
        clientHeaders
      );
      assert.equal(strangerAnchor.status, 403);
      assert.equal(strangerAnchor.body.error_code, 'FORBIDDEN');

      const strangerCancel = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h04_0001/cancel',
        { party_id: STRANGER, reason: 'hijack' },
        clientHeaders
      );
      assert.equal(strangerCancel.status, 403);
      assert.equal(strangerCancel.body.error_code, 'FORBIDDEN');

      const strangerResolve = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h04_0001/resolve',
        { actor_id: STRANGER, resolution_action: 'check_timeout' },
        clientHeaders
      );
      assert.equal(strangerResolve.status, 403);
      assert.equal(strangerResolve.body.error_code, 'FORBIDDEN');

      // Party A drops anchor
      const anchorPin = { lat: 23.733, lon: 90.3929, timestamp: new Date().toISOString(), accuracy_meters: 5 };
      const anchorRes = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h04_0001/anchor',
        { party_id: PARTY_A, anchor_pin: anchorPin },
        clientHeaders
      );
      assert.equal(anchorRes.status, 200);
      const qrNonce = anchorRes.body.commitment.ephemeral_qr_nonce;
      const bleChallenge = anchorRes.body.ble_challenge;

      // Forged future clock in ANCHOR_DROPPED attempting premature NO_SHOW_ZONE_A -> 409
      const prematureNoShow = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h04_0001/resolve',
        {
          actor_id: PARTY_A,
          resolution_action: 'check_timeout',
          first_party_present: true,
          evaluated_at: '2099-01-01T00:00:00Z',
        },
        clientHeaders
      );
      assert.equal(prematureNoShow.status, 409);
      assert.equal(prematureNoShow.body.error_code, 'INVALID_STATE_TRANSITION');

      // Party A attempting proximity-proof on their own anchor -> 403
      const selfVerify = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h04_0001/proximity-proof',
        {
          schema_version: '1.0.0',
          commitment_id: 'cmt_adv_h04_0001',
          party_id: PARTY_A,
          proof_method: 'ble_qr',
          anchor_pin: anchorPin,
          verifier_pin: { lat: 23.733, lon: 90.3929, timestamp: new Date().toISOString(), accuracy_meters: 5 },
          ble_handshake_token: bleChallenge,
          qr_nonce: qrNonce,
          wifi_ip_match: null,
        },
        clientHeaders
      );
      assert.equal(selfVerify.status, 403);
      assert.equal(selfVerify.body.error_code, 'FORBIDDEN');

      // Non-party stranger attempting proximity-proof -> 403
      const strangerProof = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h04_0001/proximity-proof',
        {
          schema_version: '1.0.0',
          commitment_id: 'cmt_adv_h04_0001',
          party_id: STRANGER,
          proof_method: 'ble_qr',
          anchor_pin: anchorPin,
          verifier_pin: { lat: 23.733, lon: 90.3929, timestamp: new Date().toISOString(), accuracy_meters: 5 },
          ble_handshake_token: bleChallenge,
          qr_nonce: qrNonce,
          wifi_ip_match: null,
        },
        clientHeaders
      );
      assert.equal(strangerProof.status, 403);
      assert.equal(strangerProof.body.error_code, 'FORBIDDEN');

      // Party B attempting abandon_early on behalf of Party A -> 403
      const partyBAbandon = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_h04_0001/resolve',
        {
          actor_id: PARTY_B,
          resolution_action: 'abandon_early',
        },
        clientHeaders
      );
      assert.equal(partyBAbandon.status, 403);
      assert.equal(partyBAbandon.body.error_code, 'FORBIDDEN');
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-10 & H-13: blocks tampered events via HTTP POST /api/v1/recorder/events even with valid service API key', async () => {
    const tmpDir = makeTempDir('fair-adv-h10-');
    const srv = await startServer({
      port: 0,
      dbPath: path.join(tmpDir, 'fair.db'),
      apiKeys: API_KEYS,
      rateLimitMax: 200,
    });
    try {
      const base = `http://127.0.0.1:${srv.address.port}`;
      const clientHeaders = { 'X-API-Key': CLIENT_KEY };
      const serviceHeaders = { 'X-API-Key': SERVICE_KEY };
      const nowIso = new Date().toISOString();

      const cmtRes = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {
          commitment_id: 'cmt_adv_h10_0001',
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'textbook_exchange',
          rule_id: 'rule_textbook_exchange',
          rule_version_tag: '1.0.0',
          scheduled_at: nowIso,
        },
        clientHeaders
      );
      assert.equal(cmtRes.status, 201);
      const ruleVersion = cmtRes.body.commitment.rule_version;

      const baseEvent = {
        commitment_id: 'cmt_adv_h10_0001',
        event_type: 'ANCHOR_DROPPED',
        actor_id: PARTY_A,
        party_a_id: PARTY_A,
        party_b_id: PARTY_B,
        party_a_pub_key: KEY_A,
        party_b_pub_key: KEY_B,
        rule_version: ruleVersion,
        payload: { from_state: 'CREATED', to_state: 'ANCHOR_DROPPED' },
        occurred_at: new Date().toISOString(),
      };

      // Nonexistent commitment_id -> 404
      const ghostRes = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        { ...baseEvent, commitment_id: 'cmt_ghost_0001' },
        serviceHeaders
      );
      assert.equal(ghostRes.status, 404);
      assert.equal(ghostRes.body.error_code, 'COMMITMENT_NOT_FOUND');

      // actor_id: 'system:resolver' -> 403
      const sysRes = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        { ...baseEvent, actor_id: 'system:resolver' },
        serviceHeaders
      );
      assert.equal(sysRes.status, 403);
      assert.equal(sysRes.body.error_code, 'SYSTEM_ACTOR_FORBIDDEN');

      // Illegal FSM transition CREATED -> COMPLETED -> 409
      const badFsm = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        {
          ...baseEvent,
          event_type: 'COMMITMENT_COMPLETED',
          payload: { from_state: 'CREATED', to_state: 'COMPLETED' },
        },
        serviceHeaders
      );
      assert.equal(badFsm.status, 409);
      assert.equal(badFsm.body.error_code, 'INVALID_STATE_TRANSITION');

      // Backdated occurred_at -> 422 OCCURRED_AT_OUT_OF_WINDOW
      const backdated = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        { ...baseEvent, occurred_at: '2020-01-01T00:00:00Z' },
        serviceHeaders
      );
      assert.equal(backdated.status, 422);
      assert.equal(backdated.body.error_code, 'OCCURRED_AT_OUT_OF_WINDOW');

      // Valid custom event_id -> 201, then duplicate event_id -> 409 without breaking chain
      const dupPayload = { ...baseEvent, event_id: 'evt_adv_dup_0001', occurred_at: new Date().toISOString() };
      const firstAppend = await httpJson(base, 'POST', '/api/v1/recorder/events', dupPayload, serviceHeaders);
      assert.equal(firstAppend.status, 201);

      const secondAppend = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        { ...dupPayload, occurred_at: new Date().toISOString() },
        serviceHeaders
      );
      assert.equal(secondAppend.status, 409);
      assert.equal(secondAppend.body.error_code, 'CONFLICT');

      const chainCheck = srv.app.recorderClient.recorder.verifyChain();
      assert.equal(chainCheck.valid, true);
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-06, H-07, H-12 & H-18: rejects forged self-signed bundle, SSRF calendarUrl, non-allowlisted rule, and hides 500 internals', async () => {
    const tmpDir = makeTempDir('fair-adv-h06-');
    const srv = await startServer({
      port: 0,
      dbPath: path.join(tmpDir, 'fair.db'),
      apiKeys: API_KEYS,
      rateLimitMax: 200,
    });
    try {
      const base = `http://127.0.0.1:${srv.address.port}`;
      const clientHeaders = { 'X-API-Key': CLIENT_KEY };
      const adminHeaders = { 'X-API-Key': ADMIN_KEY };

      // H-06: Pubkey discovery endpoints expose the pinned recorder pubkey
      const pubRes = await httpJson(base, 'GET', '/api/v1/recorder/pubkey');
      assert.equal(pubRes.status, 200);
      assert.match(pubRes.body.recorder_pub_key, /^[0-9a-f]{64}$/);
      const wkRes = await httpJson(base, 'GET', '/.well-known/fair-recorder.json');
      assert.equal(wkRes.status, 200);
      assert.equal(wkRes.body.recorder_pub_key, pubRes.body.recorder_pub_key);

      // Build an internally consistent ReceiptProofBundle signed by an attacker's Ed25519 keypair
      const attackerKeys = generateEd25519KeyPair();
      assert.notEqual(attackerKeys.publicKeyHex, pubRes.body.recorder_pub_key);

      const issuedAt = new Date().toISOString();
      const forgedEventId = 'evt_forged_0001';
      const forgedCmtId = 'cmt_forged_0001';
      const eventHash = sha256Prefixed(canonicalizeJson({ forged: true, commitment_id: forgedCmtId }));
      const partyAReceipt = signPartyReceipt({
        privateKey: attackerKeys.privateKey,
        commitment_id: forgedCmtId,
        event_hash: eventHash,
        event_id: forgedEventId,
        event_type: 'COMMITMENT_COMPLETED',
        issued_at: issuedAt,
        party_id: PARTY_A,
        receipt_id: 'rcpt_forged_001a',
        role: 'party_a',
        seq: 1,
      });
      const partyBReceipt = signPartyReceipt({
        privateKey: attackerKeys.privateKey,
        commitment_id: forgedCmtId,
        event_hash: eventHash,
        event_id: forgedEventId,
        event_type: 'COMMITMENT_COMPLETED',
        issued_at: issuedAt,
        party_id: PARTY_B,
        receipt_id: 'rcpt_forged_001b',
        role: 'party_b',
        seq: 1,
      });
      const forgedBundle = {
        schema_version: '1.0.0',
        event_id: forgedEventId,
        seq: 1,
        commitment_id: forgedCmtId,
        event_type: 'COMMITMENT_COMPLETED',
        event_hash: eventHash,
        issued_at: issuedAt,
        recorder_pub_key: attackerKeys.publicKeyHex,
        party_a_receipt: partyAReceipt,
        party_b_receipt: partyBReceipt,
        merkle_proof: null,
        ots_anchor: null,
      };

      // Confirm forged bundle is self-consistent if pubkey is NOT pinned (pre-fix exploit condition)
      assert.equal(verifyReceiptBundle(forgedBundle).valid, true);

      // Server MUST reject forged self-signed bundle against pinned recorder_pub_key
      const verifyRes = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/verify',
        forgedBundle,
        clientHeaders
      );
      assert.equal(verifyRes.status, 200);
      assert.equal(verifyRes.body.valid, false);
      assert.equal(verifyRes.body.party_a_signature_valid, false);
      assert.equal(verifyRes.body.party_b_signature_valid, false);
      assert.ok(verifyRes.body.errors.some((e) => e.includes('expectedRecorderPubKey')));

      // H-07: SSRF calendarUrl / calendar_url override on POST /api/v1/recorder/batches/run -> 400 UNKNOWN_FIELD
      for (const body of [
        { mode: 'testnet', calendarUrl: 'http://169.254.169.254/latest' },
        { mode: 'testnet', calendar_url: 'https://evil.example' },
      ]) {
        const ssrfRes = await httpJson(base, 'POST', '/api/v1/recorder/batches/run', body, adminHeaders);
        assert.equal(ssrfRes.status, 400);
        assert.equal(ssrfRes.body.error_code, 'UNKNOWN_FIELD');
      }

      // H-12: Admin registers a lax rule, but commitment creation referencing it is blocked -> 403 RULE_NOT_ALLOWLISTED
      const laxRuleRes = await httpJson(
        base,
        'POST',
        '/api/v1/engine/rules',
        {
          rule_id: 'rule_textbook_exchange',
          vertical: 'textbook_exchange',
          rule_version_tag: '9.9.9',
          proximity_threshold_meters: 5000,
          zone_a_min_meters: 10000,
          presence_timer_seconds: 300,
          arrival_window_seconds: 900,
        },
        adminHeaders
      );
      assert.equal(laxRuleRes.status, 201);

      const useLaxRes = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {
          commitment_id: 'cmt_adv_h12_0001',
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'textbook_exchange',
          rule_id: 'rule_textbook_exchange',
          rule_version_tag: '9.9.9',
          expected_rule_version: laxRuleRes.body.rule_version,
          scheduled_at: new Date().toISOString(),
        },
        clientHeaders
      );
      assert.equal(useLaxRes.status, 403);
      assert.equal(useLaxRes.body.error_code, 'RULE_NOT_ALLOWLISTED');

      // H-18: Generic 500 error never leaks internal file paths or error message
      const origConsoleError = console.error;
      console.error = () => {};
      try {
        srv.app.router.getPartyCommitments = () => {
          throw new Error('SQLITE_SECRET_PATH /tmp/secret.db');
        };
        const errRes = await httpJson(
          base,
          'GET',
          `/api/v1/router/parties/${PARTY_A}/commitments`,
          undefined,
          clientHeaders
        );
        assert.equal(errRes.status, 500);
        assert.deepEqual(errRes.body, {
          error_code: 'INTERNAL_SERVER_ERROR',
          message: 'Internal server error',
        });
        assert.equal(JSON.stringify(errRes.body).includes('SQLITE_SECRET_PATH'), false);
        assert.equal(JSON.stringify(errRes.body).includes('/tmp/secret.db'), false);
      } finally {
        console.error = origConsoleError;
      }
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-05 & H-19: MockRecorderClient refuses live/testnet OTS, formats evt_<8>_<8hex>, and rejects forged/unanchored bundles', () => {
    const mock = new MockRecorderClient();

    assert.throws(
      () => mock.runBatch({ mode: 'live' }),
      (err) => err instanceof BadRequestError && err.errorCode === 'MOCK_CANNOT_RUN_LIVE_OTS'
    );
    assert.throws(
      () => mock.runBatch({ mode: 'testnet' }),
      (err) => err instanceof BadRequestError && err.errorCode === 'MOCK_CANNOT_RUN_LIVE_OTS'
    );

    const { event } = mock.appendEvent({
      commitment_id: 'cmt_mock_adv_0001',
      event_type: 'COMMITMENT_CREATED',
      actor_id: PARTY_A,
      party_a_id: PARTY_A,
      party_b_id: PARTY_B,
      party_a_pub_key: KEY_A,
      party_b_pub_key: KEY_B,
      rule_version: `sha256:${'a'.repeat(64)}`,
      payload: { from_state: null, to_state: 'CREATED' },
      occurred_at: new Date().toISOString(),
    });
    assert.match(event.event_id, /^evt_\d{8}_[0-9a-f]{8}$/);

    // Out-of-window occurred_at rejected by MockRecorderClient
    assert.throws(
      () =>
        mock.appendEvent({
          commitment_id: 'cmt_mock_adv_0001',
          event_type: 'ANCHOR_DROPPED',
          actor_id: PARTY_A,
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          rule_version: `sha256:${'a'.repeat(64)}`,
          payload: { from_state: 'CREATED', to_state: 'ANCHOR_DROPPED' },
          occurred_at: '2020-01-01T00:00:00Z',
        }),
      (err) => err instanceof UnprocessableError && err.errorCode === 'OCCURRED_AT_OUT_OF_WINDOW'
    );

    mock.runBatch({ mode: 'mock_calendar' });
    const mockBatched = mock.getEventReceipts(event.event_id);

    // Mock bundle fails requireAnchored: true
    const anchoredRes = mock.verifyBundle(mockBatched, { requireAnchored: true });
    assert.equal(anchoredRes.valid, false);
    assert.equal(anchoredRes.ots_anchor_valid, false);

    // Self-signed attacker bundle rejected by MockRecorderClient.verifyBundle
    const attackerKeys = generateEd25519KeyPair();
    const issuedAt = new Date().toISOString();
    const eventHash = sha256Prefixed('forged-mock');
    const forged = {
      schema_version: '1.0.0',
      event_id: 'evt_forged_9999',
      seq: 1,
      commitment_id: 'cmt_mock_adv_0001',
      event_type: 'COMMITMENT_CREATED',
      event_hash: eventHash,
      issued_at: issuedAt,
      recorder_pub_key: attackerKeys.publicKeyHex,
      party_a_receipt: signPartyReceipt({
        privateKey: attackerKeys.privateKey,
        commitment_id: 'cmt_mock_adv_0001',
        event_hash: eventHash,
        event_id: 'evt_forged_9999',
        event_type: 'COMMITMENT_CREATED',
        issued_at: issuedAt,
        party_id: PARTY_A,
        receipt_id: 'rcpt_forged_a',
        role: 'party_a',
        seq: 1,
      }),
      party_b_receipt: signPartyReceipt({
        privateKey: attackerKeys.privateKey,
        commitment_id: 'cmt_mock_adv_0001',
        event_hash: eventHash,
        event_id: 'evt_forged_9999',
        event_type: 'COMMITMENT_CREATED',
        issued_at: issuedAt,
        party_id: PARTY_B,
        receipt_id: 'rcpt_forged_b',
        role: 'party_b',
        seq: 1,
      }),
      merkle_proof: null,
      ots_anchor: null,
    };
    const forgedCheck = mock.verifyBundle(forged);
    assert.equal(forgedCheck.valid, false);
    assert.equal(forgedCheck.party_a_signature_valid, false);
    assert.equal(forgedCheck.party_b_signature_valid, false);
  });

  it('Hardening regression: blocks 0.0.0.0/0 Wi-Fi CIDR, antipodal NaN, URL %ZZ 500, router nonce leak, batch upgrade RBAC, and H-10 replay/mismatch', async () => {
    const { haversineMeters } = require('../src/common/geo');
    // Antipodal Haversine must be finite (~20,015 km), never NaN
    const antipodalDist = haversineMeters({ lat: 23.733, lon: 90.3929 }, { lat: -23.733, lon: -89.6071 });
    assert.equal(Number.isFinite(antipodalDist), true);
    assert.ok(antipodalDist > 20_000_000);

    const tmpDir = makeTempDir('fair-adv-reg-');
    const srv = await startServer({
      port: 0,
      dbPath: path.join(tmpDir, 'fair.db'),
      otsMode: 'mock_calendar',
      allowMockOts: true,
      apiKeys: API_KEYS,
      rateLimitMax: 200,
    });
    try {
      const base = `http://127.0.0.1:${srv.address.port}`;
      const clientHeaders = { 'X-API-Key': CLIENT_KEY };
      const serviceHeaders = { 'X-API-Key': SERVICE_KEY };

      // Malformed percent encoding must return 400, not 500
      const badEncoding = await httpJson(base, 'GET', '/api/v1/resolver/commitments/%ZZ', undefined, clientHeaders);
      assert.equal(badEncoding.status, 400);
      assert.equal(badEncoding.body.error_code, 'INVALID_URL_ENCODING');

      // Batch upgrade RBAC: unauth 401, client 403
      const upgUnauth = await httpJson(base, 'POST', '/api/v1/recorder/batches/batch_none/upgrade', {});
      assert.equal(upgUnauth.status, 401);
      const upgClient = await httpJson(base, 'POST', '/api/v1/recorder/batches/batch_none/upgrade', {}, clientHeaders);
      assert.equal(upgClient.status, 403);

      // Create commitment and drop anchor
      const cmtRes = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {
          commitment_id: 'cmt_adv_reg_0001',
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'textbook_exchange',
          rule_id: 'rule_textbook_exchange',
          rule_version_tag: '1.0.0',
          scheduled_at: new Date().toISOString(),
        },
        clientHeaders
      );
      assert.equal(cmtRes.status, 201);
      const ruleVersion = cmtRes.body.commitment.rule_version;

      const anchorPin = {
        lat: 23.733,
        lon: 90.3929,
        timestamp: new Date().toISOString(),
        accuracy_meters: 5.0,
      };
      const anchorRes = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_reg_0001/anchor',
        { party_id: PARTY_A, anchor_pin: anchorPin },
        clientHeaders
      );
      assert.equal(anchorRes.status, 200);
      const qrNonce = anchorRes.body.commitment.ephemeral_qr_nonce;

      // Router GET /parties/:id/commitments over HTTP must strip ephemeral_qr_nonce
      const routerPartyRes = await httpJson(
        base,
        'GET',
        `/api/v1/router/parties/${PARTY_A}/commitments`,
        undefined,
        clientHeaders
      );
      assert.equal(routerPartyRes.status, 200);
      assert.equal(routerPartyRes.body.commitments.length, 1);
      assert.equal(routerPartyRes.body.commitments[0].ephemeral_qr_nonce, null);

      // Wi-Fi fallback 0.0.0.0/0 CIDR bypass and public IPs must fail 422
      const wifiZeroCidr = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_reg_0001/proximity-proof',
        {
          schema_version: '1.0.0',
          commitment_id: 'cmt_adv_reg_0001',
          party_id: PARTY_B,
          proof_method: 'wifi_fallback',
          anchor_pin: anchorPin,
          verifier_pin: {
            lat: 23.7331,
            lon: 90.393,
            timestamp: new Date().toISOString(),
            accuracy_meters: 5.0,
          },
          ble_handshake_token: null,
          qr_nonce: qrNonce,
          wifi_ip_match: {
            party_a_ip: '192.168.1.10',
            party_b_ip: '192.168.2.20',
            subnet_cidr: '0.0.0.0/0',
          },
        },
        clientHeaders
      );
      assert.equal(wifiZeroCidr.status, 422);
      assert.equal(wifiZeroCidr.body.error_code, 'WIFI_SUBNET_MISMATCH');

      const wifiPublicIp = await httpJson(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_adv_reg_0001/proximity-proof',
        {
          schema_version: '1.0.0',
          commitment_id: 'cmt_adv_reg_0001',
          party_id: PARTY_B,
          proof_method: 'wifi_fallback',
          anchor_pin: anchorPin,
          verifier_pin: {
            lat: 23.7331,
            lon: 90.393,
            timestamp: new Date().toISOString(),
            accuracy_meters: 5.0,
          },
          ble_handshake_token: null,
          qr_nonce: qrNonce,
          wifi_ip_match: {
            party_a_ip: '8.8.8.10',
            party_b_ip: '8.8.8.20',
            subnet_cidr: '8.8.8.0/24',
          },
        },
        clientHeaders
      );
      assert.equal(wifiPublicIp.status, 422);
      assert.equal(wifiPublicIp.body.error_code, 'WIFI_SUBNET_MISMATCH');

      // H-10: mismatched party_b_pub_key / rule_version rejected, and replay of transition with new event_id rejected
      const mismatchRes = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        {
          commitment_id: 'cmt_adv_reg_0001',
          event_type: 'PROXIMITY_VERIFIED',
          actor_id: PARTY_B,
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: 'f'.repeat(64),
          rule_version: ruleVersion,
          payload: { from_state: 'ANCHOR_DROPPED', to_state: 'PROXIMITY_VERIFIED' },
          occurred_at: new Date().toISOString(),
        },
        serviceHeaders
      );
      assert.equal(mismatchRes.status, 409);
      assert.equal(mismatchRes.body.error_code, 'COMMITMENT_FIELD_MISMATCH');

      const validSvcEvent = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        {
          commitment_id: 'cmt_adv_reg_0001',
          event_type: 'PROXIMITY_VERIFIED',
          actor_id: PARTY_B,
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          rule_version: ruleVersion,
          payload: { from_state: 'ANCHOR_DROPPED', to_state: 'PROXIMITY_VERIFIED' },
          occurred_at: new Date().toISOString(),
        },
        serviceHeaders
      );
      assert.equal(validSvcEvent.status, 201);

      // Replay same transition with a fresh event_id -> 409 INVALID_STATE_TRANSITION (state advanced!)
      const replaySvcEvent = await httpJson(
        base,
        'POST',
        '/api/v1/recorder/events',
        {
          commitment_id: 'cmt_adv_reg_0001',
          event_type: 'PROXIMITY_VERIFIED',
          actor_id: PARTY_B,
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          rule_version: ruleVersion,
          payload: { from_state: 'ANCHOR_DROPPED', to_state: 'PROXIMITY_VERIFIED' },
          occurred_at: new Date().toISOString(),
        },
        serviceHeaders
      );
      assert.equal(replaySvcEvent.status, 409);
      assert.equal(replaySvcEvent.body.error_code, 'INVALID_STATE_TRANSITION');
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
