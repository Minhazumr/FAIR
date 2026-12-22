'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { startServer } = require('../../backend/src/server');
const {
  generateEd25519KeyPair,
  signPartyReceipt,
  verifyBatchSummarySignature,
  verifyReceiptBundle,
} = require('../../recorder/src');
const { SchemaValidator } = require('../src/schema-validator');
const { verifyAllInvariants } = require('../src/invariants');

const PARTY_A = 'simqa_party_a_0001';
const PARTY_B = 'simqa_party_b_0002';
const KEY_A = 'a'.repeat(64);
const KEY_B = 'b'.repeat(64);

const ADMIN_KEY = 'simqa-admin-key-0001';
const SERVICE_KEY = 'simqa-service-key-0001';
const CLIENT_KEY = 'simqa-client-key-0001';

const ANCHOR_PIN = {
  lat: 23.733,
  lon: 90.3929,
  timestamp: '2026-12-11T10:02:00Z',
  accuracy_meters: 5,
};

const NEAR_PIN = {
  lat: 23.7331,
  lon: 90.393,
  timestamp: '2026-12-11T10:05:00Z',
  accuracy_meters: 5,
};

async function httpRequest(baseUrl, method, urlPath, rawBody, headers = {}) {
  const reqHeaders = { ...headers };
  let body;
  if (rawBody !== undefined) {
    if (typeof rawBody === 'string') {
      body = rawBody;
      if (!reqHeaders['Content-Type']) {
        reqHeaders['Content-Type'] = 'application/json';
      }
    } else {
      body = JSON.stringify(rawBody);
      reqHeaders['Content-Type'] = 'application/json';
    }
  }
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: reqHeaders,
    body,
  });
  const text = await res.text();
  let parsed = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
  }
  return {
    status: res.status,
    headers: res.headers,
    body: parsed,
  };
}

describe('Sim/QA Failure-Mode Test Pack (Negative Probes)', () => {
  it('Probe 1 & 2: rejects replayed receipts, duplicate event_id replays, replayed QR/BLE proofs, and forged/self-signed signatures', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-simqa-replay-sig-'));
    const srv = await startServer({
      port: 0,
      host: '127.0.0.1',
      dbPath: path.join(tmpDir, 'fair.db'),
      recorderDbPath: path.join(tmpDir, 'recorder.db'),
      otsDir: path.join(tmpDir, 'ots'),
      otsMode: 'mock_calendar',
      allowMockOts: true,
      allowOccurredAtSkew: true,
      testClockOverride: true,
      rateLimitMax: 1000,
      apiKeys: {
        admin: ADMIN_KEY,
        service: SERVICE_KEY,
        client: CLIENT_KEY,
      },
    });

    try {
      const base = `http://127.0.0.1:${srv.address.port}`;
      const clientHdr = { 'X-API-Key': CLIENT_KEY };
      const serviceHdr = { 'X-API-Key': SERVICE_KEY };
      const pubKeyRes = await httpRequest(base, 'GET', '/api/v1/recorder/pubkey');
      assert.equal(pubKeyRes.status, 200);
      const pinnedPubKey = pubKeyRes.body.recorder_pub_key;

      // Create two distinct commitments A and B
      const cA = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {
          commitment_id: 'cmt_probe_replay_a',
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'textbook_exchange',
          rule_id: 'rule_textbook_exchange',
          rule_version_tag: '1.0.0',
          scheduled_at: '2026-12-11T10:00:00Z',
        },
        clientHdr
      );
      assert.equal(cA.status, 201);

      const cB = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {
          commitment_id: 'cmt_probe_replay_b',
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'textbook_exchange',
          rule_id: 'rule_textbook_exchange',
          rule_version_tag: '1.0.0',
          scheduled_at: '2026-12-11T10:00:00Z',
        },
        clientHdr
      );
      assert.equal(cB.status, 201);

      // Anchor both commitments
      const a1 = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_probe_replay_a/anchor',
        { party_id: PARTY_A, anchor_pin: ANCHOR_PIN, evaluated_at: '2026-12-11T10:02:00Z' },
        clientHdr
      );
      assert.equal(a1.status, 200);

      const b1 = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_probe_replay_b/anchor',
        { party_id: PARTY_A, anchor_pin: ANCHOR_PIN, evaluated_at: '2026-12-11T10:02:00Z' },
        clientHdr
      );
      assert.equal(b1.status, 200);

      // Probe 1a: Replay Commitment A's qr_nonce + ble_handshake_token against Commitment B -> 422
      const replayProofRes = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_probe_replay_b/proximity-proof',
        {
          schema_version: '1.0.0',
          commitment_id: 'cmt_probe_replay_b',
          party_id: PARTY_B,
          proof_method: 'ble_qr',
          anchor_pin: ANCHOR_PIN,
          verifier_pin: NEAR_PIN,
          ble_handshake_token: a1.body.ble_challenge,
          qr_nonce: a1.body.commitment.ephemeral_qr_nonce,
          wifi_ip_match: null,
          evaluated_at: '2026-12-11T10:05:00Z',
        },
        clientHdr
      );
      assert.equal(replayProofRes.status, 422);

      // Probe 1b: Replay exact event_id on /api/v1/recorder/events -> 409 CONFLICT, no seq gap
      const replayEventRes = await httpRequest(
        base,
        'POST',
        '/api/v1/recorder/events',
        {
          event_id: a1.body.event.event_id,
          commitment_id: 'cmt_probe_replay_b',
          event_type: 'PROXIMITY_VERIFIED',
          actor_id: PARTY_B,
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          rule_version: b1.body.commitment.rule_version,
          payload: { from_state: 'ANCHOR_DROPPED', to_state: 'PROXIMITY_VERIFIED', vertical: 'textbook_exchange' },
          occurred_at: new Date().toISOString(),
        },
        serviceHdr
      );
      assert.equal(replayEventRes.status, 409);

      // Probe 1c: Replay Commitment A's receipt bundle for Commitment B's invariant check -> must fail verification
      const replayedBundle = {
        ...a1.body.receipts,
        commitment_id: 'cmt_probe_replay_b',
      };
      const replayedVerifyHttp = await httpRequest(
        base,
        'POST',
        '/api/v1/recorder/verify',
        replayedBundle,
        clientHdr
      );
      assert.equal(replayedVerifyHttp.status, 200);
      assert.equal(replayedVerifyHttp.body.valid, false);

      // Also verify invariant verifier catches mismatched/replayed receipt on commitment B
      const invReplay = verifyAllInvariants({
        records: [
          {
            commitment: b1.body.commitment,
            expected_terminal_state: 'ANCHOR_DROPPED',
            expected_event_count: 2,
            events: [cB.body.event, b1.body.event],
            receipts: [cB.body.receipts, a1.body.receipts],
            scoring_stub: null,
          },
        ],
        allEvents: [cA.body.event, cB.body.event, a1.body.event, b1.body.event],
        batches: [],
        otsDir: path.join(tmpDir, 'ots'),
        recorderPubKey: pinnedPubKey,
        validator: new SchemaValidator(),
      });
      assert.equal(invReplay.passed, false);
      assert.ok(invReplay.stats.receipt_verification_failures >= 1);

      // Batch events so we can test Merkle + batch root signature forgery
      const batchRes = await httpRequest(
        base,
        'POST',
        '/api/v1/recorder/batches/run',
        { mode: 'mock_calendar' },
        serviceHdr
      );
      assert.equal(batchRes.status, 200);

      const batchedReceiptRes = await httpRequest(
        base,
        'GET',
        `/api/v1/recorder/events/${a1.body.event.event_id}/receipts`,
        undefined,
        clientHdr
      );
      assert.equal(batchedReceiptRes.status, 200);
      const validBundle = batchedReceiptRes.body;
      assert.equal(
        verifyReceiptBundle(validBundle, { expectedRecorderPubKey: pinnedPubKey, requireBatched: true }).valid,
        true
      );

      // Probe 2a: Forged Ed25519 signature on party_a_receipt
      const forgedSigBundle = structuredClone(validBundle);
      forgedSigBundle.party_a_receipt.signature = '0'.repeat(128);
      const forgedVerify = await httpRequest(base, 'POST', '/api/v1/recorder/verify', forgedSigBundle, clientHdr);
      assert.equal(forgedVerify.status, 200);
      assert.equal(forgedVerify.body.valid, false);

      // Probe 2b: Tampered payload_hash / merkle sibling
      const tamperedMerkleBundle = structuredClone(validBundle);
      tamperedMerkleBundle.merkle_proof.merkle_root = 'sha256:' + 'f'.repeat(64);
      const tamperedVerify = await httpRequest(base, 'POST', '/api/v1/recorder/verify', tamperedMerkleBundle, clientHdr);
      assert.equal(tamperedVerify.status, 200);
      assert.equal(tamperedVerify.body.valid, false);

      // Probe 2c: Attacker self-signed receipt bundle with rogue Ed25519 keypair
      const rogueKeys = generateEd25519KeyPair();
      const rogueReceiptA = signPartyReceipt({
        privateKey: rogueKeys.privateKey,
        commitment_id: validBundle.commitment_id,
        event_hash: validBundle.event_hash,
        event_id: validBundle.event_id,
        event_type: validBundle.event_type,
        issued_at: validBundle.issued_at,
        party_id: validBundle.party_a_receipt.party_id,
        receipt_id: validBundle.party_a_receipt.receipt_id,
        role: 'party_a',
        seq: validBundle.seq,
      });
      const rogueReceiptB = signPartyReceipt({
        privateKey: rogueKeys.privateKey,
        commitment_id: validBundle.commitment_id,
        event_hash: validBundle.event_hash,
        event_id: validBundle.event_id,
        event_type: validBundle.event_type,
        issued_at: validBundle.issued_at,
        party_id: validBundle.party_b_receipt.party_id,
        receipt_id: validBundle.party_b_receipt.receipt_id,
        role: 'party_b',
        seq: validBundle.seq,
      });
      const selfSignedBundle = {
        ...structuredClone(validBundle),
        recorder_pub_key: rogueKeys.publicKeyHex,
        party_a_receipt: rogueReceiptA,
        party_b_receipt: rogueReceiptB,
      };
      const selfSignedHttp = await httpRequest(base, 'POST', '/api/v1/recorder/verify', selfSignedBundle, clientHdr);
      assert.equal(selfSignedHttp.status, 200);
      assert.equal(selfSignedHttp.body.valid, false);

      // Probe 2d: Forged batch root hybrid signature (Ed25519 or ML-DSA)
      const forgedBatch = structuredClone(batchRes.body);
      forgedBatch.root_signature.ed25519_sig = 'f'.repeat(128);
      const batchCheck = verifyBatchSummarySignature(forgedBatch, {
        expectedRecorderPubKey: pinnedPubKey,
        expectedRecorderPqPubKey: pubKeyRes.body.pq_pub_key,
      });
      assert.equal(batchCheck.valid, false);
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Probe 3 & 4: blocks out-of-order FSM events and duplicate terminal transitions with zero extra Recorder events', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-simqa-fsm-'));
    const srv = await startServer({
      port: 0,
      host: '127.0.0.1',
      dbPath: path.join(tmpDir, 'fair.db'),
      recorderDbPath: path.join(tmpDir, 'recorder.db'),
      otsDir: path.join(tmpDir, 'ots'),
      otsMode: 'mock_calendar',
      allowMockOts: true,
      allowOccurredAtSkew: true,
      testClockOverride: true,
      rateLimitMax: 1000,
      apiKeys: {
        admin: ADMIN_KEY,
        service: SERVICE_KEY,
        client: CLIENT_KEY,
      },
    });

    try {
      const base = `http://127.0.0.1:${srv.address.port}`;
      const clientHdr = { 'X-API-Key': CLIENT_KEY };
      const serviceHdr = { 'X-API-Key': SERVICE_KEY };

      // Create commitment
      const c0 = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {
          commitment_id: 'cmt_probe_order_0001',
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'equipment_loan',
          rule_id: 'rule_equipment_loan',
          rule_version_tag: '1.0.0',
          scheduled_at: '2026-12-11T10:00:00Z',
        },
        clientHdr
      );
      assert.equal(c0.status, 201);
      const ruleVersion = c0.body.commitment.rule_version;

      // Probe 3a: Out-of-order proximity-proof before anchor drop -> 409
      const skipAnchorProof = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_probe_order_0001/proximity-proof',
        {
          schema_version: '1.0.0',
          commitment_id: 'cmt_probe_order_0001',
          party_id: PARTY_B,
          proof_method: 'ble_qr',
          anchor_pin: ANCHOR_PIN,
          verifier_pin: NEAR_PIN,
          ble_handshake_token: 'ble_ch_' + '1'.repeat(64),
          qr_nonce: 'qr_missing_0001',
          wifi_ip_match: null,
          evaluated_at: '2026-12-11T10:05:00Z',
        },
        clientHdr
      );
      assert.equal(skipAnchorProof.status, 409);
      assert.equal(skipAnchorProof.body.error_code, 'INVALID_STATE_TRANSITION');

      // Probe 3b: Out-of-order resolve COMPLETED directly from CREATED -> 409
      const earlyResolve = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_probe_order_0001/resolve',
        { actor_id: PARTY_A, evaluated_at: '2026-12-11T10:05:00Z' },
        clientHdr
      );
      assert.equal(earlyResolve.status, 409);

      // Probe 3c: Out-of-order /api/v1/recorder/events injection jumping CREATED -> COMPLETED -> 409
      const injectJump = await httpRequest(
        base,
        'POST',
        '/api/v1/recorder/events',
        {
          commitment_id: 'cmt_probe_order_0001',
          event_type: 'COMMITMENT_COMPLETED',
          actor_id: PARTY_A,
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          rule_version: ruleVersion,
          payload: { from_state: 'CREATED', to_state: 'COMPLETED', vertical: 'equipment_loan' },
          occurred_at: new Date().toISOString(),
        },
        serviceHdr
      );
      assert.equal(injectJump.status, 409);
      assert.equal(injectJump.body.error_code, 'INVALID_STATE_TRANSITION');

      // Confirm still only 1 Recorder event on this commitment
      const routeBefore = await httpRequest(
        base,
        'GET',
        '/api/v1/router/commitments/cmt_probe_order_0001/route',
        undefined,
        clientHdr
      );
      assert.equal(routeBefore.status, 200);
      assert.equal(routeBefore.body.events.length, 1);

      // Progress validly to COMPLETED: T1 -> T4 -> T9
      const t1 = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_probe_order_0001/anchor',
        { party_id: PARTY_A, anchor_pin: ANCHOR_PIN, evaluated_at: '2026-12-11T10:02:00Z' },
        clientHdr
      );
      assert.equal(t1.status, 200);

      const t4 = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_probe_order_0001/proximity-proof',
        {
          schema_version: '1.0.0',
          commitment_id: 'cmt_probe_order_0001',
          party_id: PARTY_B,
          proof_method: 'ble_qr',
          anchor_pin: ANCHOR_PIN,
          verifier_pin: NEAR_PIN,
          ble_handshake_token: t1.body.ble_challenge,
          qr_nonce: t1.body.commitment.ephemeral_qr_nonce,
          wifi_ip_match: null,
          evaluated_at: '2026-12-11T10:05:00Z',
        },
        clientHdr
      );
      assert.equal(t4.status, 200);

      const t9 = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_probe_order_0001/resolve',
        { actor_id: PARTY_A, evaluated_at: '2026-12-11T10:10:00Z' },
        clientHdr
      );
      assert.equal(t9.status, 200);
      assert.equal(t9.body.commitment.state, 'COMPLETED');

      // Probe 4: Duplicate terminal transitions (resolve again, cancel, drop anchor, recorder inject) -> all 409, 0 events
      const dupResolve = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_probe_order_0001/resolve',
        { actor_id: PARTY_B, evaluated_at: '2026-12-11T10:11:00Z' },
        clientHdr
      );
      assert.equal(dupResolve.status, 409);
      assert.equal(dupResolve.body.error_code, 'INVALID_STATE_TRANSITION');

      const postTermCancel = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_probe_order_0001/cancel',
        { party_id: PARTY_A, reason: 'post_terminal', evaluated_at: '2026-12-11T10:11:00Z' },
        clientHdr
      );
      assert.equal(postTermCancel.status, 409);

      const postTermAnchor = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments/cmt_probe_order_0001/anchor',
        { party_id: PARTY_A, anchor_pin: ANCHOR_PIN, evaluated_at: '2026-12-11T10:11:00Z' },
        clientHdr
      );
      assert.equal(postTermAnchor.status, 409);

      const postTermInject = await httpRequest(
        base,
        'POST',
        '/api/v1/recorder/events',
        {
          commitment_id: 'cmt_probe_order_0001',
          event_type: 'COMMITMENT_COMPLETED',
          actor_id: PARTY_A,
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          rule_version: ruleVersion,
          payload: { from_state: 'COMPLETED', to_state: 'COMPLETED', vertical: 'equipment_loan' },
          occurred_at: new Date().toISOString(),
        },
        serviceHdr
      );
      assert.equal(postTermInject.status, 409);

      const routeAfter = await httpRequest(
        base,
        'GET',
        '/api/v1/router/commitments/cmt_probe_order_0001/route',
        undefined,
        clientHdr
      );
      assert.equal(routeAfter.status, 200);
      assert.equal(routeAfter.body.events.length, 4);
      assert.equal(routeAfter.body.commitment.state, 'COMPLETED');
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Probe 5 & 6: rejects malformed payloads and enforces Micro-task 1 auth, scopes, and revocation', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-simqa-auth-malformed-'));
    const srv = await startServer({
      port: 0,
      host: '127.0.0.1',
      dbPath: path.join(tmpDir, 'fair.db'),
      recorderDbPath: path.join(tmpDir, 'recorder.db'),
      otsDir: path.join(tmpDir, 'ots'),
      otsMode: 'mock_calendar',
      allowMockOts: true,
      allowOccurredAtSkew: true,
      testClockOverride: true,
      rateLimitMax: 1000,
      apiKeys: {
        admin: ADMIN_KEY,
        service: SERVICE_KEY,
        client: CLIENT_KEY,
      },
    });

    try {
      const base = `http://127.0.0.1:${srv.address.port}`;
      const adminHdr = { 'X-API-Key': ADMIN_KEY };
      const clientHdr = { 'X-API-Key': CLIENT_KEY };

      // Probe 5: Malformed payloads
      const emptyBodyRes = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        '',
        clientHdr
      );
      assert.equal(emptyBodyRes.status, 400);
      assert.equal(emptyBodyRes.body.error_code, 'EMPTY_BODY');

      const badJsonRes = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        '{"party_a_id":',
        clientHdr
      );
      assert.equal(badJsonRes.status, 400);
      assert.equal(badJsonRes.body.error_code, 'INVALID_JSON');

      const unknownFieldRes = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'textbook_exchange',
          rule_id: 'rule_textbook_exchange',
          rule_version_tag: '1.0.0',
          scheduled_at: '2026-12-11T10:00:00Z',
          unexpected_hacker_field: true,
        },
        clientHdr
      );
      assert.equal(unknownFieldRes.status, 400);
      assert.equal(unknownFieldRes.body.error_code, 'UNKNOWN_FIELD');

      const badUrlRes = await httpRequest(
        base,
        'GET',
        '/api/v1/router/parties/%ZZ_bad_pct/commitments',
        undefined,
        clientHdr
      );
      assert.equal(badUrlRes.status, 400);
      assert.equal(badUrlRes.body.error_code, 'INVALID_URL_ENCODING');

      const oversizeRes = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        '{"pad":"' + 'x'.repeat(1024 * 1024 + 64) + '"}',
        clientHdr
      );
      assert.equal(oversizeRes.status, 400);
      assert.equal(oversizeRes.body.error_code, 'PAYLOAD_TOO_LARGE');

      // Probe 6: Auth failures from Micro-task 1 (missing, invalid, per-key scope, revocation)
      assert.equal(
        (await httpRequest(base, 'POST', '/api/v1/resolver/commitments', {})).status,
        401
      );
      assert.equal(
        (
          await httpRequest(base, 'POST', '/api/v1/resolver/commitments', {}, {
            'X-API-Key': 'bogus-key',
          })
        ).status,
        401
      );

      // Issue scoped key with ONLY router:read, verify 403 INSUFFICIENT_SCOPE on resolver write
      const scopedRes = await httpRequest(
        base,
        'POST',
        '/api/v1/auth/keys',
        { role: 'client', scopes: ['router:read'], label: 'simqa-scoped' },
        adminHdr
      );
      assert.equal(scopedRes.status, 201);
      const scopedKey = scopedRes.body.api_key;
      const scopedKeyId = scopedRes.body.key_id;

      const scopedReadOk = await httpRequest(
        base,
        'GET',
        `/api/v1/router/parties/${PARTY_A}/commitments`,
        undefined,
        { 'X-API-Key': scopedKey }
      );
      assert.equal(scopedReadOk.status, 200);

      const scopedWriteDenied = await httpRequest(
        base,
        'POST',
        '/api/v1/resolver/commitments',
        {},
        { 'X-API-Key': scopedKey }
      );
      assert.equal(scopedWriteDenied.status, 403);
      assert.equal(scopedWriteDenied.body.error_code, 'INSUFFICIENT_SCOPE');

      // Revoke scoped key -> immediate 401 API_KEY_REVOKED on previously allowed router:read
      const revokeRes = await httpRequest(
        base,
        'POST',
        `/api/v1/auth/keys/${scopedKeyId}/revoke`,
        { reason: 'simqa_probe_revoke' },
        adminHdr
      );
      assert.equal(revokeRes.status, 200);

      const revokedDenied = await httpRequest(
        base,
        'GET',
        `/api/v1/router/parties/${PARTY_A}/commitments`,
        undefined,
        { 'X-API-Key': scopedKey }
      );
      assert.equal(revokedDenied.status, 401);
      assert.equal(revokedDenied.body.error_code, 'API_KEY_REVOKED');
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Checklist review gate: verifies boundary invariants (empty scoring stub, zero external deps)', () => {
    const { evaluateScoringStub } = require('../../backend/scoring');
    const stub = evaluateScoringStub({
      schema_version: '1.0.0',
      commitment_id: 'cmt_gate_0001',
      party_id: PARTY_A,
      vertical: 'textbook_exchange',
      terminal_state: 'COMPLETED',
      rule_version: 'sha256:' + 'a'.repeat(64),
      occurred_at: '2026-12-11T10:00:00Z',
    });
    assert.equal(stub.status, 'unimplemented_stub');
    assert.equal(stub.activity_points_delta, null);
    assert.equal(stub.fairness_points_delta, null);

    for (const pkgPath of [
      path.resolve(__dirname, '../../backend/package.json'),
      path.resolve(__dirname, '../../recorder/package.json'),
      path.resolve(__dirname, '../package.json'),
    ]) {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      assert.equal(pkg.dependencies, undefined, `${pkgPath} must have zero external dependencies`);
    }
  });
});
