'use strict';

/**
 * FAIR key->party binding first slice (Chats row1332, promotion step 2
 * of the (d) parity packet; promotes its binding todo). A bound key
 * acts only for its party on commitment/party/receipt reads+writes
 * and cannot use global routes; unbound legacy keys keep previous
 * behaviour, flagged party_binding:'legacy_unbound' in metadata.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const { startServer } = require('../src/server');
const { createAuthenticator } = require('../src/common/auth');
const { openDatabase } = require('../src/common/db');

const A = 'simdev_party_a_0001';
const B = 'simdev_party_b_0002';
const C = 'simdev_party_c_0003';
const D = 'simdev_party_d_0004';
const ADMIN = 'bind-admin-key-0001';
const BOUND_A = 'bind-client-a-key-0001';
const BOUND_C = 'bind-client-c-key-0001';
const LEGACY = 'bind-legacy-client-0001';
const BOUND_ADMIN_A = 'bind-admin-a-key-0001';

async function httpJson(base, method, urlPath, body, key) {
  const headers = key ? { 'X-API-Key': key } : {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${base}${urlPath}`, {
    method, headers, body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

function commitment(id, pa, pb, nowIso) {
  return {
    commitment_id: id, party_a_id: pa, party_b_id: pb,
    party_a_pub_key: 'a'.repeat(64), party_b_pub_key: 'b'.repeat(64),
    vertical: 'textbook_exchange', rule_id: 'rule_textbook_exchange',
    rule_version_tag: '1.0.0', scheduled_at: nowIso,
    meeting_point_hint: { lat: 23.733, lon: 90.3929, label: 'TSC Dhaka' },
  };
}

describe('party binding: identity + migration (unit)', () => {
  it('authorize() returns party identity; legacy keys flagged unbound', () => {
    const auth = createAuthenticator({
      client: [{ key: BOUND_A, party_id: A }, LEGACY],
    });
    const bound = auth.authorize({ headers: { 'x-api-key': BOUND_A } }, ['client'], 'resolver:read');
    assert.equal(bound.party_id, A);
    assert.equal(bound.party_binding, 'bound');
    const legacy = auth.authorize({ headers: { 'x-api-key': LEGACY } }, ['client'], 'resolver:read');
    assert.equal(legacy.party_id, null);
    assert.equal(legacy.party_binding, 'legacy_unbound');
    assert.throws(() => auth.createKey({ role: 'client', party_id: 'x' }), /party_id/);
  });

  it('pre-binding api_keys table gains party_id in place', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-bind-mig-'));
    try {
      const dbPath = path.join(dir, 'old.db');
      const old = new DatabaseSync(dbPath);
      old.exec(`CREATE TABLE api_keys (key_id TEXT PRIMARY KEY, role TEXT NOT NULL,
        scopes_json TEXT NOT NULL, key_salt TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE,
        label TEXT, created_at TEXT NOT NULL, revoked_at TEXT, revocation_reason TEXT);`);
      old.close();
      const db = openDatabase(dbPath);
      const cols = db.prepare('PRAGMA table_info(api_keys)').all().map((c) => c.name);
      assert.ok(cols.includes('party_id'));
      db.close();
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('party binding: HTTP enforcement', () => {
  it('bound key cannot act for another party; legacy unchanged; global routes closed to bound', async () => {
    const srv = await startServer({
      port: 0, dbPath: ':memory:', useMockRecorder: true, rateLimitMax: 200,
      apiKeys: {
        admin: [ADMIN, { key: BOUND_ADMIN_A, party_id: A }],
        client: [{ key: BOUND_A, party_id: A }, { key: BOUND_C, party_id: C }, LEGACY],
      },
    });
    try {
      const base = `http://127.0.0.1:${srv.address.port}`;
      const nowIso = new Date().toISOString();

      // Admin mints a bound key; metadata flags bound vs legacy.
      const minted = await httpJson(base, 'POST', '/api/v1/auth/keys',
        { role: 'client', party_id: B, label: 'bound-b' }, ADMIN);
      assert.equal(minted.status, 201);
      assert.equal(minted.body.party_id, B);
      assert.equal(minted.body.party_binding, 'bound');
      const badParty = await httpJson(base, 'POST', '/api/v1/auth/keys',
        { role: 'client', party_id: 'nope' }, ADMIN);
      assert.equal(badParty.status, 400);
      const listed = await httpJson(base, 'GET', '/api/v1/auth/keys', undefined, ADMIN);
      assert.ok(listed.body.keys.some((k) => k.party_binding === 'legacy_unbound'));
      assert.ok(listed.body.keys.some((k) => k.label === 'bound-b' && k.party_binding === 'bound'));

      // Writes: bound A creates A-B, cannot create C-D; legacy can.
      const c1 = await httpJson(base, 'POST', '/api/v1/resolver/commitments',
        commitment('cmt_bind_0001', A, B, nowIso), BOUND_A);
      assert.equal(c1.status, 201);
      const cForeign = await httpJson(base, 'POST', '/api/v1/resolver/commitments',
        commitment('cmt_bind_0002', C, D, nowIso), BOUND_A);
      assert.equal(cForeign.status, 403);
      assert.equal(cForeign.body.error_code, 'PARTY_BINDING_MISMATCH');
      const cLegacy = await httpJson(base, 'POST', '/api/v1/resolver/commitments',
        commitment('cmt_bind_0002', C, D, nowIso), LEGACY);
      assert.equal(cLegacy.status, 201);

      // Reads: commitment, party list, route envelope.
      assert.equal((await httpJson(base, 'GET',
        '/api/v1/resolver/commitments/cmt_bind_0001', undefined, BOUND_A)).status, 200);
      assert.equal((await httpJson(base, 'GET',
        '/api/v1/resolver/commitments/cmt_bind_0001', undefined, BOUND_C)).status, 403);
      assert.equal((await httpJson(base, 'GET',
        `/api/v1/router/parties/${A}/commitments`, undefined, BOUND_A)).status, 200);
      assert.equal((await httpJson(base, 'GET',
        `/api/v1/router/parties/${B}/commitments`, undefined, BOUND_A)).status, 403);
      assert.equal((await httpJson(base, 'GET',
        '/api/v1/router/commitments/cmt_bind_0001/route', undefined, BOUND_C)).status, 403);

      // Action write: bound A cannot anchor as B, can anchor as A.
      const pin = { lat: 23.733, lon: 90.3929, timestamp: nowIso, accuracy_meters: 5 };
      const anchorAsB = await httpJson(base, 'POST',
        '/api/v1/resolver/commitments/cmt_bind_0001/anchor',
        { party_id: B, anchor_pin: pin }, BOUND_A);
      assert.equal(anchorAsB.status, 403);
      assert.equal(anchorAsB.body.error_code, 'PARTY_BINDING_MISMATCH');
      const anchorAsA = await httpJson(base, 'POST',
        '/api/v1/resolver/commitments/cmt_bind_0001/anchor',
        { party_id: A, anchor_pin: pin }, BOUND_A);
      assert.equal(anchorAsA.status, 200);

      // Receipts: read + verify bound to receipt parties.
      const eventId = c1.body.event.event_id;
      const rcpts = await httpJson(base, 'GET',
        `/api/v1/recorder/events/${eventId}/receipts`, undefined, BOUND_A);
      assert.equal(rcpts.status, 200);
      assert.equal((await httpJson(base, 'GET',
        `/api/v1/recorder/events/${eventId}/receipts`, undefined, BOUND_C)).status, 403);
      assert.equal((await httpJson(base, 'POST', '/api/v1/recorder/verify',
        rcpts.body, BOUND_A)).status, 200);
      assert.equal((await httpJson(base, 'POST', '/api/v1/recorder/verify',
        rcpts.body, BOUND_C)).status, 403);

      // Global routes: bound admin cannot mint keys or run batches.
      const escape = await httpJson(base, 'POST', '/api/v1/auth/keys',
        { role: 'client' }, BOUND_ADMIN_A);
      assert.equal(escape.status, 403);
      assert.equal(escape.body.error_code, 'PARTY_BINDING_MISMATCH');
      assert.equal((await httpJson(base, 'POST', '/api/v1/recorder/batches/run',
        {}, BOUND_ADMIN_A)).status, 403);
    } finally { await srv.close(); }
  });
});
