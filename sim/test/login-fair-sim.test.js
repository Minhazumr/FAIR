'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');

const cryptoWrapper = require('../../recorder/src/crypto-wrapper');
const { createApp } = require('../../backend/src/app');
const { evaluateScoringStub } = require('../../backend/scoring');

const {
  COOLING_OFF_MS,
  H02_SIMULATION_BANNER,
  MockH02IdentityRoot,
  verifyHybridPayload,
} = require('../src/login-sim/h02-mock-identity-root');
const {
  GRANT_DOMAIN_TAG,
  REVOKE_DOMAIN_TAG,
  RECOVERY_CANCEL_DOMAIN_TAG,
  MandateStore,
  buildGrantSignPayload,
  createArgon2idKdfProvider,
  createScryptFallbackKdfProvider,
} = require('../src/login-sim/mandate-store');
const {
  AGENT_TOKEN_REQ_DOMAIN_TAG,
  SESSION_TOKEN_DOMAIN_TAG,
  TokenService,
  buildAgentTokenChallengePayload,
} = require('../src/login-sim/token-service');
const {
  RecorderAuditAdapter,
} = require('../src/login-sim/recorder-audit-adapter');
const {
  REGISTERED_ENDPOINTS,
  LIST_USER_DOMAIN_TAG,
  LIST_AGENT_DOMAIN_TAG,
  createLoginSimServer,
} = require('../src/login-sim/http-server');

function makeGrantBody({
  identityRoot,
  userId,
  deviceId,
  agentId,
  scopes = ['score:read', 'commitment:create'],
  verticalLimits = ['textbook_exchange', 'equipment_loan'],
  valueCaps = { max_amount_bdt: 2500 },
  requestedDimensions = ['activity_tier', 'completion_ratio'],
  issuedAt,
  expiresAt,
  simOtp = null,
  grantRequestId = null,
}) {
  const agent = identityRoot.getAgent(agentId);
  const payload = buildGrantSignPayload({
    user_id: userId,
    device_id: deviceId,
    agent_id: agentId,
    agent_key_fingerprint: agent.agent_key_fingerprint,
    app_id: 'app_campus_sim',
    scopes,
    vertical_limits: verticalLimits,
    value_caps: valueCaps,
    requested_dimensions: requestedDimensions,
    issued_at: issuedAt,
    expires_at: expiresAt,
  });
  const sig = identityRoot.signAsDevice(userId, deviceId, GRANT_DOMAIN_TAG, payload);
  return {
    user_id: userId,
    device_id: deviceId,
    agent_id: agentId,
    app_id: 'app_campus_sim',
    scopes,
    vertical_limits: verticalLimits,
    value_caps: valueCaps,
    requested_dimensions: requestedDimensions,
    issued_at: issuedAt,
    expires_at: expiresAt,
    granting_device_signature: sig,
    ...(simOtp ? { sim_otp: simOtp } : {}),
    ...(grantRequestId ? { grant_request_id: grantRequestId } : {}),
  };
}

describe('Workstream (c): Simulated Login with FAIR Mandate & Token Layer', () => {
  it('exposes strictly the 5 specified endpoints (no 6th) and explicit H-02 simulation banners', async () => {
    let clockMs = Date.parse('2026-12-10T08:00:00.000Z');
    const sim = createLoginSimServer({ now: () => clockMs });
    const { baseUrl } = await sim.start();

    try {
      const routes = sim.getRegisteredRoutes();
      assert.equal(routes.length, 5);
      assert.deepEqual(
        routes.map((r) => `${r.method} ${r.path}`),
        [
          'GET /.well-known/fair-login.json',
          'POST /api/v1/login/grant',
          'POST /api/v1/login/token',
          'POST /api/v1/login/revoke',
          'GET /api/v1/login/grants',
        ]
      );
      assert.equal(REGISTERED_ENDPOINTS.length, 5);

      const discRes = await fetch(`${baseUrl}/.well-known/fair-login.json`, { redirect: 'manual' });
      assert.equal(discRes.status, 200);
      const disc = await discRes.json();
      assert.equal(disc.simulation_only, true);
      assert.equal(disc.h02_status, H02_SIMULATION_BANNER.h02_status);
      assert.equal(disc.alg_id, 'hybrid:ed25519+ml-dsa-65');
      assert.equal(Object.keys(disc.endpoints).length, 5);
      assert.equal(disc.max_token_ttl_seconds, 900);

      // Probe potential 6th endpoints — all must return 404
      const disallowedPaths = [
        ['POST', '/api/v1/login/fallback'],
        ['POST', '/api/v1/login/recover'],
        ['POST', '/api/v1/login/refresh'],
        ['POST', '/api/v1/login/verify'],
        ['POST', '/api/v1/login/introspect'],
        ['GET', '/api/v1/login/score'],
      ];
      for (const [method, p] of disallowedPaths) {
        const res = await fetch(`${baseUrl}${p}`, {
          method,
          headers: method === 'POST' ? { 'Content-Type': 'application/json' } : {},
          body: method === 'POST' ? '{}' : undefined,
        });
        assert.equal(res.status, 404, `Expected 404 for ${method} ${p}`);
        const err = await res.json();
        assert.equal(err.error, 'ENDPOINT_NOT_FOUND');
      }
    } finally {
      await sim.close();
    }
  });

  it('completes human <=3 step grant and agent <=2 call flow (plus 1-call cached discovery) with hybrid PQ signatures and ML-KEM-768 channel', async () => {
    let clockMs = Date.parse('2026-12-10T09:00:00.000Z');
    const sim = createLoginSimServer({ now: () => clockMs });
    const { baseUrl } = await sim.start();

    try {
      // First-time device with simVerified=false performs inline step-0 SIM OTP (3 steps total)
      const human = sim.identityRoot.registerHumanRoot({
        userId: 'user_rahim',
        phone: '+8801711000001',
        simVerified: false,
      });
      const agent = sim.identityRoot.createAgentIdentity({
        agentId: 'agent_buyer_01',
        ownerUserId: 'user_rahim',
        withKem: true,
      });

      const step0Otp = sim.mandateStore.issueSimOtp('user_rahim');
      const issuedAt = new Date(clockMs).toISOString();
      const expiresAt = new Date(clockMs + 7 * 24 * 60 * 60 * 1000).toISOString();

      const grantBody = makeGrantBody({
        identityRoot: sim.identityRoot,
        userId: 'user_rahim',
        deviceId: human.device_id,
        agentId: agent.agent_id,
        issuedAt,
        expiresAt,
        simOtp: step0Otp.otp_code,
      });

      const grantRes = await fetch(`${baseUrl}/api/v1/login/grant`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(grantBody),
        redirect: 'manual',
      });
      assert.equal(grantRes.status, 201);
      const grantJson = await grantRes.json();
      assert.ok(grantJson.steps_used <= 3);
      assert.equal(grantJson.steps_used, 3);
      assert.equal(grantJson.mandate.alg_id, 'hybrid:ed25519+ml-dsa-65');
      assert.equal(grantJson.granting_device_signature.alg_id, 'hybrid:ed25519+ml-dsa-65');

      const mandateId = grantJson.mandate.mandate_id;

      // Agent flow: strictly <= 2 API calls, zero browser, zero redirects, zero user credentials
      let agentApiCalls = 0;

      // Call 1: Discovery + inline challenge
      const discRes = await fetch(`${baseUrl}/.well-known/fair-login.json`, { redirect: 'manual' });
      agentApiCalls += 1;
      assert.equal(discRes.status, 200);
      const disc = await discRes.json();
      const nonce1 = disc.inline_challenge.nonce;

      // Call 2: Exchange mandate + agent hybrid signature -> <= 15 min token + ML-KEM-768 channel key
      const signedAt1 = new Date(clockMs).toISOString();
      const challengePayload1 = buildAgentTokenChallengePayload({
        mandate_id: mandateId,
        nonce: nonce1,
        signed_at: signedAt1,
        requested_scopes: ['score:read'],
        requested_vertical: 'textbook_exchange',
        requested_value: 1500,
        requested_dimensions: ['activity_tier'],
      });
      const agentSig1 = agent.sign(AGENT_TOKEN_REQ_DOMAIN_TAG, challengePayload1);

      const tokRes = await fetch(`${baseUrl}/api/v1/login/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mandate_id: mandateId,
          nonce: nonce1,
          signed_at: signedAt1,
          agent_signature: agentSig1,
          requested_scopes: ['score:read'],
          requested_vertical: 'textbook_exchange',
          requested_value: 1500,
          requested_dimensions: ['activity_tier'],
          client_kem_pub_key: agent.kem_public_key_b64,
        }),
        redirect: 'manual',
      });
      agentApiCalls += 1;
      assert.equal(tokRes.status, 200);
      assert.ok(agentApiCalls <= 2);

      const tokJson = await tokRes.json();
      assert.equal(tokJson.alg_id, 'hybrid:ed25519+ml-dsa-65');
      assert.equal(tokJson.signature.alg_id, 'hybrid:ed25519+ml-dsa-65');
      assert.ok(tokJson.expires_in > 0 && tokJson.expires_in <= 900);
      assert.deepEqual(tokJson.scopes, ['score:read']);

      // Verify ML-KEM-768 shared secret matches server key confirmation
      assert.equal(tokJson.session_channel.alg_id, 'ml-kem-768');
      const decapsulatedSecret = agent.decapsulateSessionKey(tokJson.session_channel.ciphertext_b64);
      const expectedConfirm = require('../../recorder/src/canonical').sha256Prefixed(
        Buffer.from(`${tokJson.token_id}:${decapsulatedSecret.toString('hex')}`, 'utf8')
      );
      assert.equal(tokJson.session_channel.key_confirmation_hash, expectedConfirm);

      // Verify token via TokenService & GET /api/v1/login/grants (agent-self view)
      const verified = sim.tokenService.verifySessionToken(tokJson.access_token, {
        requiredScope: 'score:read',
        vertical: 'textbook_exchange',
        amount: 1500,
        requestedDimensions: ['activity_tier'],
      });
      assert.equal(verified.valid, true);

      const grantsAgentRes = await fetch(`${baseUrl}/api/v1/login/grants`, {
        headers: { Authorization: `Bearer ${tokJson.access_token}` },
      });
      assert.equal(grantsAgentRes.status, 200);
      const grantsAgentJson = await grantsAgentRes.json();
      assert.equal(grantsAgentJson.view, 'agent_self');
      assert.equal(grantsAgentJson.mandates.length, 1);
      assert.equal(grantsAgentJson.mandates[0].user_id, undefined);
      assert.equal(grantsAgentJson.mandates[0].sim_phone, undefined);

      // 1-call cached discovery + inline challenge flow
      const inlineNonce = 'agent_cached_nonce_0001';
      const signedAt2 = new Date(clockMs + 1000).toISOString();
      const challengePayload2 = buildAgentTokenChallengePayload({
        mandate_id: mandateId,
        nonce: inlineNonce,
        signed_at: signedAt2,
      });
      const tokRes1Call = await fetch(`${baseUrl}/api/v1/login/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mandate_id: mandateId,
          nonce: inlineNonce,
          signed_at: signedAt2,
          agent_signature: agent.sign(AGENT_TOKEN_REQ_DOMAIN_TAG, challengePayload2),
        }),
      });
      assert.equal(tokRes1Call.status, 200);

      // Replay of same inline nonce fails
      const replayRes = await fetch(`${baseUrl}/api/v1/login/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mandate_id: mandateId,
          nonce: inlineNonce,
          signed_at: signedAt2,
          agent_signature: agent.sign(AGENT_TOKEN_REQ_DOMAIN_TAG, challengePayload2),
        }),
      });
      assert.equal(replayRes.status, 409);

      // User view on GET /api/v1/login/grants
      const tsHeader = new Date(clockMs).toISOString();
      const userListSig = human.sign(LIST_USER_DOMAIN_TAG, {
        user_id: 'user_rahim',
        device_id: human.device_id,
        timestamp: tsHeader,
      });
      const grantsUserRes = await fetch(`${baseUrl}/api/v1/login/grants?view=user&user_id=user_rahim`, {
        headers: {
          'x-fair-user-id': 'user_rahim',
          'x-fair-device-id': human.device_id,
          'x-fair-timestamp': tsHeader,
          'x-fair-device-signature': JSON.stringify(userListSig),
        },
      });
      assert.equal(grantsUserRes.status, 200);
      const grantsUserJson = await grantsUserRes.json();
      assert.equal(grantsUserJson.view, 'user');
      assert.equal(grantsUserJson.mandates.length, 1);

      // Tamper detection on BOTH halves (Ed25519 and ML-DSA-65) of mandate & token signatures
      const storedMandate = sim.mandateStore.getMandate(mandateId);
      assert.equal(sim.mandateStore.verifyMandateSignature(storedMandate).valid, true);

      const tamperedMandateEd = structuredClone(storedMandate);
      tamperedMandateEd.granting_device_signature.ed25519_sig =
        (tamperedMandateEd.granting_device_signature.ed25519_sig[0] === 'a' ? 'b' : 'a') +
        tamperedMandateEd.granting_device_signature.ed25519_sig.slice(1);
      assert.equal(sim.mandateStore.verifyMandateSignature(tamperedMandateEd).valid, false);
      assert.equal(sim.mandateStore.verifyMandateSignature(tamperedMandateEd).ed25519_valid, false);

      const tamperedMandatePq = structuredClone(storedMandate);
      const origB64 = tamperedMandatePq.granting_device_signature.mldsa_sig;
      tamperedMandatePq.granting_device_signature.mldsa_sig =
        (origB64[0] === 'A' ? 'B' : 'A') + origB64.slice(1);
      assert.equal(sim.mandateStore.verifyMandateSignature(tamperedMandatePq).valid, false);
      assert.equal(sim.mandateStore.verifyMandateSignature(tamperedMandatePq).mldsa_valid, false);

      const envelope = JSON.parse(Buffer.from(tokJson.access_token, 'base64url').toString('utf8'));
      const badEdEnv = structuredClone(envelope);
      badEdEnv.signature.ed25519_sig = '0'.repeat(128);
      const badEdRes = sim.tokenService.verifySessionToken(
        Buffer.from(JSON.stringify(badEdEnv), 'utf8').toString('base64url')
      );
      assert.equal(badEdRes.valid, false);
      assert.equal(badEdRes.ed25519_valid, false);

      const badPqEnv = structuredClone(envelope);
      badPqEnv.signature.mldsa_sig = (badPqEnv.signature.mldsa_sig[0] === 'A' ? 'B' : 'A') +
        badPqEnv.signature.mldsa_sig.slice(1);
      const badPqRes = sim.tokenService.verifySessionToken(
        Buffer.from(JSON.stringify(badPqEnv), 'utf8').toString('base64url')
      );
      assert.equal(badPqRes.valid, false);
      assert.equal(badPqRes.mldsa_valid, false);
    } finally {
      await sim.close();
    }
  });

  it('rejects over-scoped requests without trimming, blocks agent self-grant/widening, and enforces instant revocation', async () => {
    let clockMs = Date.parse('2026-12-10T10:00:00.000Z');
    const sim = createLoginSimServer({ tokenSampleEvery: 2, now: () => clockMs });
    const { baseUrl } = await sim.start();

    try {
      const human = sim.identityRoot.registerHumanRoot({
        userId: 'user_sadia',
        phone: '+8801811000002',
        simVerified: true,
      });
      const agent = sim.identityRoot.createAgentIdentity({
        agentId: 'agent_helper_02',
        ownerUserId: 'user_sadia',
      });

      const issuedAt = new Date(clockMs).toISOString();
      const expiresAt = new Date(clockMs + 3600_000).toISOString();

      // Agent cannot self-grant
      const selfGrantRes = await fetch(`${baseUrl}/api/v1/login/grant`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          user_id: 'user_sadia',
          device_id: agent.agent_id,
          agent_id: agent.agent_id,
          scopes: ['score:read'],
          issued_at: issuedAt,
          expires_at: expiresAt,
          granting_device_signature: agent.sign(GRANT_DOMAIN_TAG, { self: true }),
        }),
      });
      assert.equal(selfGrantRes.status, 403);
      assert.equal((await selfGrantRes.json()).error, 'AGENT_SELF_GRANT_FORBIDDEN');

      // Valid human grant
      const grantRes = await fetch(`${baseUrl}/api/v1/login/grant`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makeGrantBody({
            identityRoot: sim.identityRoot,
            userId: 'user_sadia',
            deviceId: human.device_id,
            agentId: agent.agent_id,
            scopes: ['score:read', 'commitment:read'],
            verticalLimits: ['equipment_loan'],
            valueCaps: { max_amount_bdt: 1000 },
            requestedDimensions: ['activity_tier'],
            issuedAt,
            expiresAt,
          })
        ),
      });
      assert.equal(grantRes.status, 201);
      const { mandate } = await grantRes.json();

      // Cannot widen existing mandate
      assert.throws(
        () =>
          sim.mandateStore.narrowMandateScopes({
            mandateId: mandate.mandate_id,
            userId: 'user_sadia',
            deviceId: human.device_id,
            newScopes: ['score:read', 'checkin:write'],
            deviceSignature: human.sign('FAIR-LOGIN-NARROW-V1:', {
              mandate_id: mandate.mandate_id,
              new_scopes: ['checkin:write', 'score:read'],
            }),
          }),
        (err) => err.code === 'SCOPE_WIDENING_FORBIDDEN'
      );
      assert.throws(() => sim.mandateStore.widenMandate(), (err) => err.code === 'SCOPE_WIDENING_FORBIDDEN');

      // Over-scoped token requests MUST be rejected (403/422), NEVER silently trimmed
      const overScopeCases = [
        {
          label: 'scope ceiling exceeded',
          extra: { requested_scopes: ['score:read', 'checkin:write'] },
          expectedStatus: 403,
          expectedCode: 'SCOPE_EXCEEDED',
        },
        {
          label: 'vertical limit exceeded',
          extra: { requested_vertical: 'tutor_booking' },
          expectedStatus: 403,
          expectedCode: 'VERTICAL_LIMIT_EXCEEDED',
        },
        {
          label: 'value cap exceeded',
          extra: { requested_value: 1001 },
          expectedStatus: 403,
          expectedCode: 'VALUE_CAP_EXCEEDED',
        },
        {
          label: 'TTL > 15 min',
          extra: { requested_ttl_seconds: 901 },
          expectedStatus: 422,
          expectedCode: 'TTL_EXCEEDS_MAX',
        },
        {
          label: 'raw history dimension rejected',
          extra: { requested_dimensions: ['raw_events'] },
          expectedStatus: 403,
          expectedCode: 'RAW_HISTORY_FORBIDDEN',
        },
      ];

      let nonceCounter = 0;
      for (const tc of overScopeCases) {
        nonceCounter += 1;
        const nonce = `over_nonce_${nonceCounter}`;
        const signedAt = new Date(clockMs).toISOString();
        const ch = buildAgentTokenChallengePayload({
          mandate_id: mandate.mandate_id,
          nonce,
          signed_at: signedAt,
          ...tc.extra,
        });
        const res = await fetch(`${baseUrl}/api/v1/login/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mandate_id: mandate.mandate_id,
            nonce,
            signed_at: signedAt,
            agent_signature: agent.sign(AGENT_TOKEN_REQ_DOMAIN_TAG, ch),
            ...tc.extra,
          }),
        });
        assert.equal(res.status, tc.expectedStatus, tc.label);
        assert.equal((await res.json()).error, tc.expectedCode, tc.label);
      }

      // Issue 3 valid tokens to exercise sampled audit logging (sampleEvery=2 -> logs 1st and 3rd)
      let latestAccessToken = null;
      for (let i = 1; i <= 3; i += 1) {
        const nonce = `valid_nonce_${i}`;
        const signedAt = new Date(clockMs).toISOString();
        const ch = buildAgentTokenChallengePayload({
          mandate_id: mandate.mandate_id,
          nonce,
          signed_at: signedAt,
        });
        const res = await fetch(`${baseUrl}/api/v1/login/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mandate_id: mandate.mandate_id,
            nonce,
            signed_at: signedAt,
            agent_signature: agent.sign(AGENT_TOKEN_REQ_DOMAIN_TAG, ch),
          }),
        });
        assert.equal(res.status, 200);
        const json = await res.json();
        latestAccessToken = json.access_token;
      }

      assert.equal(sim.tokenService.verifySessionToken(latestAccessToken).valid, true);

      // Instant revocation via POST /api/v1/login/revoke
      const revokeSig = human.sign(REVOKE_DOMAIN_TAG, {
        mandate_id: mandate.mandate_id,
        actor_id: 'user_sadia',
        reason: 'agent_retired',
      });
      const revRes = await fetch(`${baseUrl}/api/v1/login/revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mandate_id: mandate.mandate_id,
          actor_type: 'user',
          actor_id: 'user_sadia',
          device_id: human.device_id,
          actor_signature: revokeSig,
          reason: 'agent_retired',
        }),
      });
      assert.equal(revRes.status, 200);
      const revJson = await revRes.json();
      assert.equal(revJson.revoked, true);
      assert.equal(revJson.grace_window_seconds, 0);

      // VERY NEXT /token call fails immediately (zero grace window)
      const postRevNonce = 'post_revoke_nonce_01';
      const postRevSignedAt = new Date(clockMs).toISOString();
      const postRevRes = await fetch(`${baseUrl}/api/v1/login/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mandate_id: mandate.mandate_id,
          nonce: postRevNonce,
          signed_at: postRevSignedAt,
          agent_signature: agent.sign(
            AGENT_TOKEN_REQ_DOMAIN_TAG,
            buildAgentTokenChallengePayload({
              mandate_id: mandate.mandate_id,
              nonce: postRevNonce,
              signed_at: postRevSignedAt,
            })
          ),
        }),
      });
      assert.equal(postRevRes.status, 403);
      assert.equal((await postRevRes.json()).error, 'MANDATE_REVOKED');

      // VERY NEXT protected call with already-issued Bearer token fails immediately (zero grace window)
      const protectedRes = await fetch(`${baseUrl}/api/v1/login/grants`, {
        headers: { Authorization: `Bearer ${latestAccessToken}` },
      });
      assert.equal(protectedRes.status, 403);
      assert.equal((await protectedRes.json()).error, 'MANDATE_REVOKED');
      assert.equal(sim.tokenService.verifySessionToken(latestAccessToken).code, 'MANDATE_REVOKED');

      // Audit chain integrity & sampling check
      const stats = sim.auditAdapter.getStats();
      assert.equal(stats.token_issuance_attempts, 3);
      assert.equal(stats.token_issuances_logged, 2); // sampled every 2nd attempt
      const auditCheck = sim.auditAdapter.verifyAuditChain();
      assert.equal(auditCheck.valid, true, auditCheck.errors.join('; '));
      assert.equal(auditCheck.event_count, 4); // 1 grant + 2 sampled tokens + 1 revocation
    } finally {
      await sim.close();
    }
  });

  it('enforces §3A password + SIM OTP fallback, 24h cooling-off, existing-device cancel, no widening/pre-fallback grants, and agent rejection', () => {
    let clockMs = Date.parse('2026-12-10T11:00:00.000Z');
    const identityRoot = new MockH02IdentityRoot({ now: () => clockMs });
    const store = new MandateStore({ identityRoot, now: () => clockMs });

    try {
      // Verify switchable KDF (Node v24 argon2id default + scrypt fallback swap-in)
      const argonProvider = createArgon2idKdfProvider();
      assert.equal(argonProvider.algorithm, 'argon2id');
      assert.equal(store.kdfProvider.algorithm, 'argon2id');

      const scryptProvider = createScryptFallbackKdfProvider();
      assert.equal(scryptProvider.algorithm, 'scrypt-fallback-for-argon2id-swap-in');
      const scryptHash = scryptProvider.hashPassword('Str0ng!CampusPass99');
      assert.equal(scryptProvider.verifyPassword('Str0ng!CampusPass99', scryptHash), true);
      assert.equal(scryptProvider.verifyPassword('wrong-password', scryptHash), false);

      const human = identityRoot.registerHumanRoot({
        userId: 'user_tariq',
        phone: '+8801911000003',
        simVerified: true,
      });
      const agent = identityRoot.createAgentIdentity({
        agentId: 'agent_tutor_03',
        ownerUserId: 'user_tariq',
      });

      // Fallback rejected for agents
      assert.throws(
        () => store.enrollHumanPassword({ userId: agent.agent_id, subjectType: 'agent', password: 'Str0ng!AgentPass99' }),
        (err) => err.code === 'AGENT_FALLBACK_FORBIDDEN'
      );
      assert.throws(
        () => store.issueSimOtp(agent.agent_id),
        (err) => err.code === 'AGENT_FALLBACK_FORBIDDEN'
      );
      assert.throws(
        () => store.initiatePasswordFallback({ userId: agent.agent_id, subjectType: 'agent', password: 'x', simOtp: '123456' }),
        (err) => err.code === 'AGENT_FALLBACK_FORBIDDEN'
      );

      // Breach corpus & password hint rejection
      assert.throws(
        () => store.enrollHumanPassword({ userId: 'user_tariq', password: 'password123' }),
        (err) => err.code === 'BREACHED_PASSWORD'
      );
      assert.throws(
        () => store.enrollHumanPassword({ userId: 'user_tariq', password: 'Valid!Password99', passwordHint: 'my pet' }),
        (err) => err.code === 'PASSWORD_HINTS_FORBIDDEN'
      );

      // Enroll valid password
      const enrolled = store.enrollHumanPassword({
        userId: 'user_tariq',
        password: 'Dhaka!Campus#2026Root',
      });
      assert.equal(enrolled.kdf_algorithm, 'argon2id');

      // Pre-existing mandate & pre-fallback grant request created BEFORE fallback starts
      const preMandate = store.createMandate(
        makeGrantBody({
          identityRoot,
          userId: 'user_tariq',
          deviceId: human.device_id,
          agentId: agent.agent_id,
          issuedAt: new Date(clockMs).toISOString(),
          expiresAt: new Date(clockMs + 30 * 24 * 60 * 60 * 1000).toISOString(),
        })
      ).mandate;

      const preFallbackGrantReq = store.createGrantRequest({
        userId: 'user_tariq',
        agentId: agent.agent_id,
        requestedAtMs: clockMs,
      });

      clockMs += 10_000;

      // Password alone MUST fail (no SIM OTP)
      assert.throws(
        () => store.initiatePasswordFallback({
          userId: 'user_tariq',
          password: 'Dhaka!Campus#2026Root',
          simOtp: null,
        }),
        (err) => err.code === 'SIM_OTP_REQUIRED'
      );

      // Password + valid SIM OTP succeeds and starts 24h cooling-off
      const otp1 = store.issueSimOtp('user_tariq');
      const recovery1 = store.initiatePasswordFallback({
        userId: 'user_tariq',
        password: 'Dhaka!Campus#2026Root',
        simOtp: otp1.otp_code,
        newDeviceId: 'dev_tariq_recovered_1',
      });
      assert.equal(recovery1.status, 'COOLING_OFF');
      assert.equal(recovery1.cooling_off_until_ms, clockMs + COOLING_OFF_MS);
      assert.deepEqual(recovery1.notified_agents, [agent.agent_id]);

      // During 24h cooling-off: new device CANNOT approve grants/mandates
      clockMs += COOLING_OFF_MS - 60_000; // 23h 59m
      assert.throws(
        () =>
          store.createMandate(
            makeGrantBody({
              identityRoot,
              userId: 'user_tariq',
              deviceId: recovery1.device_id,
              agentId: agent.agent_id,
              issuedAt: new Date(clockMs).toISOString(),
              expiresAt: new Date(clockMs + 7 * 24 * 60 * 60 * 1000).toISOString(),
            })
          ),
        (err) => err.code === 'COOLING_OFF_ACTIVE'
      );

      // Existing device cancels recovery1
      const cancelSig = human.sign(RECOVERY_CANCEL_DOMAIN_TAG, {
        user_id: 'user_tariq',
        recovery_id: recovery1.recovery_id,
        cancelling_device_id: human.device_id,
      });
      const cancelRes = store.cancelPasswordFallback({
        userId: 'user_tariq',
        recoveryId: recovery1.recovery_id,
        cancellingDeviceId: human.device_id,
        deviceSignature: cancelSig,
      });
      assert.equal(cancelRes.status, 'CANCELLED');

      // Even after 24h elapses, cancelled device remains blocked
      clockMs += 120_000;
      assert.throws(
        () =>
          store.createMandate(
            makeGrantBody({
              identityRoot,
              userId: 'user_tariq',
              deviceId: recovery1.device_id,
              agentId: agent.agent_id,
              issuedAt: new Date(clockMs).toISOString(),
              expiresAt: new Date(clockMs + 7 * 24 * 60 * 60 * 1000).toISOString(),
            })
          ),
        (err) => err.code === 'DEVICE_CANCELLED'
      );

      // Second recovery without cancellation -> completes 24h cooling-off
      const otp2 = store.issueSimOtp('user_tariq');
      const recovery2 = store.initiatePasswordFallback({
        userId: 'user_tariq',
        password: 'Dhaka!Campus#2026Root',
        simOtp: otp2.otp_code,
        newDeviceId: 'dev_tariq_recovered_2',
      });

      clockMs += COOLING_OFF_MS + 1000; // 24h + 1s

      // Still CANNOT widen pre-existing mandate
      assert.throws(
        () =>
          store.narrowMandateScopes({
            mandateId: preMandate.mandate_id,
            userId: 'user_tariq',
            deviceId: recovery2.device_id,
            newScopes: ['score:read', 'commitment:create', 'checkin:write'],
            deviceSignature: recovery2.sign('FAIR-LOGIN-NARROW-V1:', {
              mandate_id: preMandate.mandate_id,
              new_scopes: ['checkin:write', 'commitment:create', 'score:read'],
            }),
          }),
        (err) => err.code === 'SCOPE_WIDENING_FORBIDDEN'
      );

      // Still CANNOT approve grant requested BEFORE fallback began
      assert.throws(
        () =>
          store.createMandate(
            makeGrantBody({
              identityRoot,
              userId: 'user_tariq',
              deviceId: recovery2.device_id,
              agentId: agent.agent_id,
              issuedAt: new Date(clockMs).toISOString(),
              expiresAt: new Date(clockMs + 7 * 24 * 60 * 60 * 1000).toISOString(),
              grantRequestId: preFallbackGrantReq.grant_request_id,
            })
          ),
        (err) => err.code === 'PRE_FALLBACK_GRANT_FORBIDDEN'
      );

      // CAN approve a fresh grant requested AFTER fallback began
      const postFallbackReq = store.createGrantRequest({
        userId: 'user_tariq',
        agentId: agent.agent_id,
        requestedAtMs: clockMs,
      });
      const postMandateRes = store.createMandate(
        makeGrantBody({
          identityRoot,
          userId: 'user_tariq',
          deviceId: recovery2.device_id,
          agentId: agent.agent_id,
          issuedAt: new Date(clockMs).toISOString(),
          expiresAt: new Date(clockMs + 7 * 24 * 60 * 60 * 1000).toISOString(),
          grantRequestId: postFallbackReq.grant_request_id,
        })
      );
      assert.equal(postMandateRes.mandate.device_id, 'dev_tariq_recovered_2');
      assert.equal(postMandateRes.mandate.created_via_recovery_id, recovery2.recovery_id);
    } finally {
      store.close();
    }
  });

  it('shares only score stub / requested dimensions (never raw event history) and verifies production isolation', async () => {
    let clockMs = Date.parse('2026-12-10T12:00:00.000Z');
    const identityRoot = new MockH02IdentityRoot({ now: () => clockMs });
    const mandateStore = new MandateStore({ identityRoot, now: () => clockMs });
    const tokenService = new TokenService({ mandateStore, now: () => clockMs });
    const auditAdapter = new RecorderAuditAdapter({ now: () => clockMs });

    try {
      const human = identityRoot.registerHumanRoot({
        userId: 'user_nadia',
        phone: '+8801611000004',
        simVerified: true,
      });
      const agent = identityRoot.createAgentIdentity({
        agentId: 'agent_relying_04',
        ownerUserId: 'user_nadia',
      });

      const { mandate } = mandateStore.createMandate(
        makeGrantBody({
          identityRoot,
          userId: 'user_nadia',
          deviceId: human.device_id,
          agentId: agent.agent_id,
          scopes: ['score:read'],
          requestedDimensions: ['activity_tier', 'completion_ratio'],
          issuedAt: new Date(clockMs).toISOString(),
          expiresAt: new Date(clockMs + 3600_000).toISOString(),
        })
      );
      auditAdapter.logGrant(mandate);

      const nonce = 'dim_nonce_01';
      const signedAt = new Date(clockMs).toISOString();
      const tokenRes = tokenService.exchangeMandateForToken({
        mandate_id: mandate.mandate_id,
        nonce,
        signed_at: signedAt,
        agent_signature: agent.sign(
          AGENT_TOKEN_REQ_DOMAIN_TAG,
          buildAgentTokenChallengePayload({
            mandate_id: mandate.mandate_id,
            nonce,
            signed_at: signedAt,
            requested_dimensions: ['activity_tier'],
          })
        ),
        requested_dimensions: ['activity_tier'],
      });

      const projection = tokenService.projectScoreDimensionsForApp({
        accessToken: tokenRes.access_token,
        commitmentId: 'cmt_sim_dim_001',
        partyId: 'user_nadia',
        requestedDimensions: ['activity_tier'],
      });
      assert.equal(projection.raw_event_history_shared, false);
      assert.equal(projection.events, undefined);
      assert.deepEqual(Object.keys(projection.shared_dimensions), ['activity_tier']);
      assert.equal(projection.scoring_stub.status, 'unimplemented_stub');
      assert.equal(projection.scoring_stub.activity_points_delta, null);
      assert.equal(projection.scoring_stub.fairness_points_delta, null);

      // Asking for an ungranted dimension or raw history fails
      assert.throws(
        () =>
          tokenService.projectScoreDimensionsForApp({
            accessToken: tokenRes.access_token,
            requestedDimensions: ['completion_ratio'],
          }),
        (err) => err.code === 'DIMENSION_CEILING_EXCEEDED'
      );
      assert.throws(
        () =>
          tokenService.projectScoreDimensionsForApp({
            accessToken: tokenRes.access_token,
            requestedDimensions: ['raw_events'],
          }),
        (err) => err.code === 'RAW_HISTORY_FORBIDDEN'
      );

      // Assert backend/scoring/index.js remains unimplemented_stub
      const directStub = evaluateScoringStub({
        commitment_id: 'cmt_boundary_01',
        party_id: 'simdev_party_01',
      });
      assert.equal(directStub.status, 'unimplemented_stub');
      assert.equal(directStub.activity_points_delta, null);
      assert.equal(directStub.fairness_points_delta, null);

      // Assert backend/src/app.js does NOT expose any /api/v1/login/* or /.well-known/fair-login.json routes
      const prodApp = createApp({
        dbPath: ':memory:',
        useMockRecorder: true,
        apiKeys: { service: 'test-service-key' },
      });
      const prodServer = http.createServer(prodApp.handler);
      await new Promise((resolve) => prodServer.listen(0, '127.0.0.1', resolve));
      const prodPort = prodServer.address().port;
      try {
        for (const ep of REGISTERED_ENDPOINTS) {
          const r = await fetch(`http://127.0.0.1:${prodPort}${ep.path}`, {
            method: ep.method,
            headers: {
              'x-api-key': 'test-service-key',
              ...(ep.method === 'POST' ? { 'Content-Type': 'application/json' } : {}),
            },
            body: ep.method === 'POST' ? '{}' : undefined,
          });
          assert.equal(r.status, 404, `Production backend must NOT expose ${ep.method} ${ep.path}`);
        }
      } finally {
        await new Promise((resolve) => prodServer.close(resolve));
        prodApp.close();
      }

      // Assert business logic files outside mandate-store.js KDF adapter do not call node:crypto directly
      const noDirectCryptoFiles = [
        'h02-mock-identity-root.js',
        'token-service.js',
        'recorder-audit-adapter.js',
        'http-server.js',
      ];
      for (const file of noDirectCryptoFiles) {
        const src = fs.readFileSync(path.resolve(__dirname, '../src/login-sim', file), 'utf8');
        assert.equal(src.includes("require('node:crypto')"), false, `${file} must route crypto via crypto-wrapper.js`);
        assert.equal(src.includes("require('crypto')"), false, `${file} must route crypto via crypto-wrapper.js`);
      }
      assert.equal(typeof cryptoWrapper.sign, 'function');
    } finally {
      auditAdapter.close();
      mandateStore.close();
    }
  });
});
