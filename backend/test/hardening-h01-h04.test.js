'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { startServer } = require('../src/server');
const { createApp } = require('../src/app');
const { createAuthenticator, DEFAULT_ROLE_SCOPES } = require('../src/common/auth');

const PARTY_A = 'simdev_party_a_0001';
const PARTY_B = 'simdev_party_b_0002';
const KEY_A = 'a'.repeat(64);
const KEY_B = 'b'.repeat(64);

const ADMIN_KEY = 'h01-admin-key-0001';
const SERVICE_KEY = 'h01-service-key-0001';
const CLIENT_KEY = 'h01-client-key-0001';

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

describe('H-01 API-Key Auth Hardening & H-04 Production Clock Guard', () => {
  it('H-01: stores keys hashed at rest in SQLite, enforces per-key scopes, and revokes keys persistently', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-h01-auth-'));
    const dbPath = path.join(tmpDir, 'fair.db');

    try {
      const srv = await startServer({
        port: 0,
        dbPath,
        useMockRecorder: true,
        apiKeys: {
          admin: ADMIN_KEY,
          service: [
            {
              key: SERVICE_KEY,
              scopes: ['engine:write'],
              label: 'engine-only-service',
            },
          ],
          client: CLIENT_KEY,
        },
        rateLimitMax: 200,
      });

      let writeOnlyKey;
      let writeOnlyKeyId;
      let readOnlyKey;

      try {
        const base = `http://127.0.0.1:${srv.address.port}`;

        // 1. Verify keys are hashed at rest in SQLite api_keys table (zero plaintext keys stored)
        const storedRows = srv.app.db.prepare('SELECT * FROM api_keys').all();
        assert.equal(storedRows.length, 3);
        for (const row of storedRows) {
          assert.match(row.key_salt, /^[0-9a-f]{32,}$/);
          assert.match(row.key_hash, /^[0-9a-f]{64}$/);
          assert.notEqual(row.key_hash, ADMIN_KEY);
          assert.notEqual(row.key_hash, SERVICE_KEY);
          assert.notEqual(row.key_hash, CLIENT_KEY);
        }
        const rawDbBytes = fs.readFileSync(dbPath, 'utf8');
        assert.equal(rawDbBytes.includes(ADMIN_KEY), false);
        assert.equal(rawDbBytes.includes(SERVICE_KEY), false);
        assert.equal(rawDbBytes.includes(CLIENT_KEY), false);

        // 2. Service key scoped only to ['engine:write'] can register rules, blocked on recorder/resolver
        const ruleTag = '1.2.0';
        const createRuleRes = await httpJson(
          base,
          'POST',
          '/api/v1/engine/rules',
          {
            rule_id: 'rule_textbook_exchange',
            vertical: 'textbook_exchange',
            rule_version_tag: ruleTag,
            proximity_threshold_meters: 60,
            zone_a_min_meters: 1200,
            presence_timer_seconds: 300,
            arrival_window_seconds: 900,
          },
          { 'X-API-Key': SERVICE_KEY }
        );
        assert.equal(createRuleRes.status, 201);

        const blockedEventsRes = await httpJson(
          base,
          'POST',
          '/api/v1/recorder/events',
          {},
          { 'X-API-Key': SERVICE_KEY }
        );
        assert.equal(blockedEventsRes.status, 403);
        assert.equal(blockedEventsRes.body.error_code, 'INSUFFICIENT_SCOPE');

        const blockedBatchRes = await httpJson(
          base,
          'POST',
          '/api/v1/recorder/batches/run',
          {},
          { 'X-API-Key': SERVICE_KEY }
        );
        assert.equal(blockedBatchRes.status, 403);
        assert.equal(blockedBatchRes.body.error_code, 'INSUFFICIENT_SCOPE');

        // 3. Admin issues scoped client keys via POST /api/v1/auth/keys
        const badScopeRes = await httpJson(
          base,
          'POST',
          '/api/v1/auth/keys',
          { role: 'client', scopes: ['engine:write'] },
          { 'X-API-Key': ADMIN_KEY }
        );
        assert.equal(badScopeRes.status, 400);
        assert.equal(badScopeRes.body.error_code, 'INVALID_SCOPE');

        // Client cannot manage API keys
        const nonAdminCreateKey = await httpJson(
          base,
          'POST',
          '/api/v1/auth/keys',
          { role: 'client', scopes: ['resolver:write'] },
          { 'X-API-Key': CLIENT_KEY }
        );
        assert.equal(nonAdminCreateKey.status, 403);

        const issuedWriterRes = await httpJson(
          base,
          'POST',
          '/api/v1/auth/keys',
          { role: 'client', scopes: ['resolver:write'], label: 'write-only-marketplace' },
          { 'X-API-Key': ADMIN_KEY }
        );
        assert.equal(issuedWriterRes.status, 201);
        writeOnlyKey = issuedWriterRes.body.api_key;
        writeOnlyKeyId = issuedWriterRes.body.key_id;
        assert.ok(writeOnlyKey.startsWith('fair_k_'));
        assert.deepEqual(issuedWriterRes.body.scopes, ['resolver:write']);

        const issuedReaderRes = await httpJson(
          base,
          'POST',
          '/api/v1/auth/keys',
          { role: 'client', scopes: ['router:read', 'resolver:read'], label: 'read-only-router' },
          { 'X-API-Key': ADMIN_KEY }
        );
        assert.equal(issuedReaderRes.status, 201);
        readOnlyKey = issuedReaderRes.body.api_key;

        // GET /api/v1/auth/keys never leaks plaintext or hashes
        const listKeysRes = await httpJson(
          base,
          'GET',
          '/api/v1/auth/keys',
          undefined,
          { 'X-API-Key': ADMIN_KEY }
        );
        assert.equal(listKeysRes.status, 200);
        const listStr = JSON.stringify(listKeysRes.body);
        assert.equal(listStr.includes(writeOnlyKey), false);
        assert.equal(listStr.includes('key_hash'), false);
        assert.equal(listStr.includes('key_salt'), false);

        // 4. Write-only key can create commitments, blocked from read/router/verify paths
        const nowIso = new Date().toISOString();
        const createCmtRes = await httpJson(
          base,
          'POST',
          '/api/v1/resolver/commitments',
          {
            commitment_id: 'cmt_h01_scope_0001',
            party_a_id: PARTY_A,
            party_b_id: PARTY_B,
            party_a_pub_key: KEY_A,
            party_b_pub_key: KEY_B,
            vertical: 'textbook_exchange',
            rule_id: 'rule_textbook_exchange',
            rule_version_tag: '1.0.0',
            scheduled_at: nowIso,
          },
          { 'X-API-Key': writeOnlyKey }
        );
        assert.equal(createCmtRes.status, 201);

        const writerBlockedGet = await httpJson(
          base,
          'GET',
          '/api/v1/resolver/commitments/cmt_h01_scope_0001',
          undefined,
          { 'X-API-Key': writeOnlyKey }
        );
        assert.equal(writerBlockedGet.status, 403);
        assert.equal(writerBlockedGet.body.error_code, 'INSUFFICIENT_SCOPE');

        const writerBlockedRouter = await httpJson(
          base,
          'GET',
          `/api/v1/router/parties/${PARTY_A}/commitments`,
          undefined,
          { 'X-API-Key': writeOnlyKey }
        );
        assert.equal(writerBlockedRouter.status, 403);
        assert.equal(writerBlockedRouter.body.error_code, 'INSUFFICIENT_SCOPE');

        // Read-only key can read commitment & router, blocked from Resolver write paths
        const readerGetRes = await httpJson(
          base,
          'GET',
          '/api/v1/resolver/commitments/cmt_h01_scope_0001',
          undefined,
          { 'X-API-Key': readOnlyKey }
        );
        assert.equal(readerGetRes.status, 200);

        const readerRouterRes = await httpJson(
          base,
          'GET',
          '/api/v1/router/commitments/cmt_h01_scope_0001/route',
          undefined,
          { 'X-API-Key': readOnlyKey }
        );
        assert.equal(readerRouterRes.status, 200);

        const readerBlockedWrite = await httpJson(
          base,
          'POST',
          '/api/v1/resolver/commitments/cmt_h01_scope_0001/cancel',
          { party_id: PARTY_A, reason: 'unauthorized_write' },
          { 'X-API-Key': readOnlyKey }
        );
        assert.equal(readerBlockedWrite.status, 403);
        assert.equal(readerBlockedWrite.body.error_code, 'INSUFFICIENT_SCOPE');

        // 5. Revoke write-only key -> immediate 401 API_KEY_REVOKED; double revoke -> 409
        const revokeRes = await httpJson(
          base,
          'POST',
          `/api/v1/auth/keys/${writeOnlyKeyId}/revoke`,
          { reason: 'compromised_client_secret' },
          { 'X-API-Key': ADMIN_KEY }
        );
        assert.equal(revokeRes.status, 200);
        assert.ok(revokeRes.body.revoked_at);
        assert.equal(revokeRes.body.revocation_reason, 'compromised_client_secret');

        const doubleRevokeRes = await httpJson(
          base,
          'POST',
          `/api/v1/auth/keys/${writeOnlyKeyId}/revoke`,
          {},
          { 'X-API-Key': ADMIN_KEY }
        );
        assert.equal(doubleRevokeRes.status, 409);
        assert.equal(doubleRevokeRes.body.error_code, 'API_KEY_ALREADY_REVOKED');

        const revokedCallRes = await httpJson(
          base,
          'POST',
          '/api/v1/resolver/commitments/cmt_h01_scope_0001/cancel',
          { party_id: PARTY_A, reason: 'after_revoke' },
          { 'X-API-Key': writeOnlyKey }
        );
        assert.equal(revokedCallRes.status, 401);
        assert.equal(revokedCallRes.body.error_code, 'API_KEY_REVOKED');

        // Also revoke bootstrap CLIENT_KEY and verify revocation persists across restart
        const clientMeta = listKeysRes.body.keys.find((k) => k.label === 'bootstrap:client');
        assert.ok(clientMeta);
        const revokeBootRes = await httpJson(
          base,
          'POST',
          `/api/v1/auth/keys/${clientMeta.key_id}/revoke`,
          { reason: 'rotation' },
          { 'X-API-Key': ADMIN_KEY }
        );
        assert.equal(revokeBootRes.status, 200);
      } finally {
        await srv.close();
      }

      // Restart against the same persistent fair.db with same bootstrap env/config:
      // revoked bootstrap client key must stay revoked!
      const restarted = await startServer({
        port: 0,
        dbPath,
        useMockRecorder: true,
        apiKeys: {
          admin: ADMIN_KEY,
          client: CLIENT_KEY,
        },
      });
      try {
        const base2 = `http://127.0.0.1:${restarted.address.port}`;
        const stillRevoked = await httpJson(
          base2,
          'GET',
          '/api/v1/resolver/commitments/cmt_h01_scope_0001',
          undefined,
          { 'X-API-Key': CLIENT_KEY }
        );
        assert.equal(stillRevoked.status, 401);
        assert.equal(stillRevoked.body.error_code, 'API_KEY_REVOKED');

        // readOnlyKey created before restart still works from hashed DB row
        const readerStillWorks = await httpJson(
          base2,
          'GET',
          '/api/v1/resolver/commitments/cmt_h01_scope_0001',
          undefined,
          { 'X-API-Key': readOnlyKey }
        );
        assert.equal(readerStillWorks.status, 200);
      } finally {
        await restarted.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-01: standalone createAuthenticator defaults role scopes and verifies constant-time digest', () => {
    const auth = createAuthenticator({
      client: 'standalone-client',
      service: 'standalone-service',
    });
    assert.equal(auth.configuredKeyCount, 2);
    const clientMatch = auth.authorize(
      { headers: { 'x-api-key': 'standalone-client' } },
      ['client'],
      'resolver:write'
    );
    assert.equal(clientMatch.role, 'client');
    assert.deepEqual(clientMatch.scopes, DEFAULT_ROLE_SCOPES.client);
  });

  it('H-04: production clock guard fails closed on backwards jumps and skew affecting FSM timeouts', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-h04-prod-'));
    const dbPath = path.join(tmpDir, 'fair.db');

    let wallMs = Date.parse('2026-12-11T10:00:00.000Z');
    let monoNs = 1_000_000_000n;

    try {
      const app = createApp({
        dbPath,
        otsMode: 'mock_calendar',
        allowMockOts: true,
        allowOccurredAtSkew: true,
        testClockOverride: false,
        apiKeys: { client: CLIENT_KEY, admin: ADMIN_KEY },
        wallNowMs: () => wallMs,
        recorderNow: () => new Date(wallMs),
        monotonicNowNs: () => monoNs,
        clockMaxBackwardJumpMs: 500,
        clockMaxSkewMs: 3000,
      });

      try {
        // 1. Create commitment at T=10:00:00Z
        const c0 = await app.resolver.createCommitment({
          commitment_id: 'cmt_h04_clock_0001',
          party_a_id: PARTY_A,
          party_b_id: PARTY_B,
          party_a_pub_key: KEY_A,
          party_b_pub_key: KEY_B,
          vertical: 'textbook_exchange',
          rule_id: 'rule_textbook_exchange',
          rule_version_tag: '1.0.0',
          scheduled_at: new Date(wallMs).toISOString(),
        });
        assert.equal(c0.commitment.state, 'CREATED');

        // 2. Advance normally +2s -> dropAnchor succeeds
        wallMs += 2000;
        monoNs += 2_000_000_000n;
        const c1 = await app.resolver.dropAnchor('cmt_h04_clock_0001', {
          party_id: PARTY_A,
          anchor_pin: {
            lat: 23.733,
            lon: 90.3929,
            timestamp: new Date(wallMs).toISOString(),
            accuracy_meters: 5,
          },
        });
        assert.equal(c1.commitment.state, 'ANCHOR_DROPPED');

        // 3. Forward wall-clock skew (+20 minutes while hrtime only advanced 1s)
        // Must FAIL CLOSED (503 CLOCK_SKEW_DETECTED) and NOT prematurely trigger T6/T7/T8 timeout!
        wallMs += 20 * 60 * 1000;
        monoNs += 1_000_000_000n;
        await assert.rejects(
          () =>
            app.resolver.resolveCommitment('cmt_h04_clock_0001', {
              actor_id: PARTY_A,
              first_party_present: true,
            }),
          (err) => err.statusCode === 503 && err.errorCode === 'CLOCK_SKEW_DETECTED'
        );
        assert.equal(app.resolver.getCommitment('cmt_h04_clock_0001').state, 'ANCHOR_DROPPED');

        // 4. Backwards jump (-60 seconds)
        // Must FAIL CLOSED (503 CLOCK_BACKWARDS_JUMP) and NOT allow bogus ABANDONED_EARLY or timestamp regression!
        wallMs = Date.parse('2026-12-11T09:59:00.000Z');
        monoNs += 500_000_000n;
        await assert.rejects(
          () =>
            app.resolver.resolveCommitment('cmt_h04_clock_0001', {
              actor_id: PARTY_A,
              resolution_action: 'abandon_early',
            }),
          (err) => err.statusCode === 503 && err.errorCode === 'CLOCK_BACKWARDS_JUMP'
        );
        assert.equal(app.resolver.getCommitment('cmt_h04_clock_0001').state, 'ANCHOR_DROPPED');
      } finally {
        app.close();
      }

      // 5. Across restart: if system clock jumped backwards before persisted commitment updated_at,
      // server fails closed (HTTP 503) and /health reports degraded clock subsystem!
      const staleWallMs = Date.parse('2026-12-11T09:55:00.000Z');
      const srv2 = await startServer({
        port: 0,
        dbPath,
        otsMode: 'mock_calendar',
        allowMockOts: true,
        allowOccurredAtSkew: true,
        testClockOverride: false,
        apiKeys: { client: CLIENT_KEY },
        wallNowMs: () => staleWallMs,
        recorderNow: () => new Date(staleWallMs),
        monotonicNowNs: () => 5_000_000_000n,
      });
      try {
        const base2 = `http://127.0.0.1:${srv2.address.port}`;
        const healthRes = await httpJson(base2, 'GET', '/health');
        assert.equal(healthRes.status, 200);
        assert.equal(healthRes.body.status, 'degraded');
        assert.equal(healthRes.body.subsystems.clock, 'CLOCK_BACKWARDS_JUMP');

        const resolveRes = await httpJson(
          base2,
          'POST',
          '/api/v1/resolver/commitments/cmt_h04_clock_0001/resolve',
          { actor_id: PARTY_A, first_party_present: true },
          { 'X-API-Key': CLIENT_KEY }
        );
        assert.equal(resolveRes.status, 503);
        assert.equal(resolveRes.body.error_code, 'CLOCK_BACKWARDS_JUMP');
      } finally {
        await srv2.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
