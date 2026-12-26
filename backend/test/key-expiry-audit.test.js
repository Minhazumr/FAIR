'use strict';

/**
 * FAIR key expiry + audit events first slice (Chats row1335 refill,
 * promotion step 3 of the (d) parity packet). Nullable expires_at:
 * NULL = no expiry (legacy unchanged); expired keys are rejected only
 * after the HMAC digest match. Key create/revoke and sensitive-scope
 * authorizations append auth_audit_events with actor key_id, and
 * create/revoke audit writes are transactional (never fail-open).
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

const ADMIN = 'expiry-admin-key-0001';
const FUTURE = '2999-01-01T00:00:00.000Z';
const PAST = '2000-01-01T00:00:00.000Z';

async function httpJson(base, method, urlPath, body, key) {
  const headers = key ? { 'X-API-Key': key } : {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${base}${urlPath}`, {
    method, headers, body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

describe('key expiry: unit', () => {
  it('future expiry authorizes and is reported; no-expiry legacy unchanged', () => {
    const auth = createAuthenticator({
      client: [{ key: 'exp-future-0001', expires_at: FUTURE }, 'exp-legacy-0001'],
    });
    const future = auth.authorize({ headers: { 'x-api-key': 'exp-future-0001' } }, ['client'], 'resolver:read');
    assert.equal(future.expires_at, FUTURE);
    const legacy = auth.authorize({ headers: { 'x-api-key': 'exp-legacy-0001' } }, ['client'], 'resolver:read');
    assert.equal(legacy.expires_at, null);
  });

  it('expired key rejected API_KEY_EXPIRED only on digest match', () => {
    const auth = createAuthenticator({ client: [{ key: 'exp-past-0001', expires_at: PAST }] });
    assert.throws(
      () => auth.authorize({ headers: { 'x-api-key': 'exp-past-0001' } }, ['client'], 'resolver:read'),
      (err) => err.errorCode === 'API_KEY_EXPIRED'
    );
    // Wrong secret: generic invalid, no expiry/existence leak.
    assert.throws(
      () => auth.authorize({ headers: { 'x-api-key': 'exp-wrong-0001' } }, ['client'], 'resolver:read'),
      (err) => err.errorCode === 'UNAUTHORIZED'
    );
  });

  it('invalid expires_at rejected at creation', () => {
    const auth = createAuthenticator({ admin: [ADMIN] });
    assert.throws(() => auth.createKey({ role: 'client', expires_at: 'not-a-date' }), /expires_at/);
    assert.throws(() => auth.createKey({ role: 'client', expires_at: 12345 }), /expires_at/);
  });

  it('pre-expiry api_keys table gains expires_at + audit table in place', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-exp-mig-'));
    try {
      const dbPath = path.join(dir, 'old.db');
      const old = new DatabaseSync(dbPath);
      old.exec(`CREATE TABLE api_keys (key_id TEXT PRIMARY KEY, role TEXT NOT NULL,
        scopes_json TEXT NOT NULL, key_salt TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE,
        label TEXT, party_id TEXT, created_at TEXT NOT NULL, revoked_at TEXT,
        revocation_reason TEXT);`);
      old.close();
      const db = openDatabase(dbPath);
      const cols = db.prepare('PRAGMA table_info(api_keys)').all().map((c) => c.name);
      assert.ok(cols.includes('expires_at'));
      const tables = db.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='auth_audit_events'"
      ).all();
      assert.equal(tables.length, 1);
      db.close();
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('key audit events: unit', () => {
  it('create/revoke/sensitive-authorize emit events with actor key_id', () => {
    const auth = createAuthenticator({ admin: [{ key: ADMIN, key_id: 'admin_1' }] });
    const created = auth.createKey({ role: 'client', expires_at: FUTURE, actor_key_id: 'admin_1' });
    assert.equal(created.expires_at, FUTURE);
    auth.authorize({ headers: { 'x-api-key': ADMIN } }, ['admin'], 'auth:keys:write');
    auth.revokeKey(created.key_id, 'test', 'admin_1');
    const events = auth.listAuditEvents();
    const types = events.map((e) => e.event_type);
    assert.ok(types.includes('key.created'));
    assert.ok(types.includes('sensitive_authorize'));
    assert.ok(types.includes('key.revoked'));
    const createdEvent = events.find((e) => e.event_type === 'key.created' && e.subject_key_id === created.key_id);
    assert.equal(createdEvent.actor_key_id, 'admin_1');
    assert.equal(createdEvent.detail.expires_at, FUTURE);
    const revokedEvent = events.find((e) => e.event_type === 'key.revoked');
    assert.equal(revokedEvent.actor_key_id, 'admin_1');
    assert.equal(revokedEvent.subject_key_id, created.key_id);
  });

  it('audit failure rolls back key creation (never fail-open)', () => {
    const db = new DatabaseSync(':memory:');
    const auth = createAuthenticator({ admin: [ADMIN] }, { db });
    db.exec(`CREATE TRIGGER fail_audit BEFORE INSERT ON auth_audit_events
             BEGIN SELECT RAISE(ABORT, 'audit down'); END;`);
    assert.throws(() => auth.createKey({ role: 'client', key_id: 'doomed_1' }), /audit down/);
    assert.equal(auth.listKeys().some((k) => k.key_id === 'doomed_1'), false);
    db.close();
  });
});

describe('key expiry + audit: HTTP', () => {
  it('POST /auth/keys accepts expires_at; expired key gets 401; audit listed', async () => {
    const srv = await startServer({ port: 0, dbPath: ':memory:', useMockRecorder: true, rateLimitMax: 200, apiKeys: { admin: [ADMIN] } });
    try {
      const base = `http://127.0.0.1:${srv.address.port}`;
      const created = await httpJson(base, 'POST', '/api/v1/auth/keys',
        { role: 'client', key: 'exp-http-past-0001', expires_at: PAST }, ADMIN);
      assert.equal(created.status, 201);
      assert.equal(created.body.expires_at, PAST);
      const use = await httpJson(base, 'GET', '/api/v1/auth/keys', undefined, 'exp-http-past-0001');
      assert.equal(use.status, 401);
      const bad = await httpJson(base, 'POST', '/api/v1/auth/keys',
        { role: 'client', expires_at: 'nope' }, ADMIN);
      assert.equal(bad.status, 400);
      const list = await httpJson(base, 'GET', '/api/v1/auth/keys', undefined, ADMIN);
      assert.equal(list.status, 200);
      assert.ok(Array.isArray(list.body.audit_events));
      assert.ok(list.body.audit_events.some(
        (e) => e.event_type === 'key.created' && e.subject_key_id === created.body.key_id && e.actor_key_id
      ));
    } finally { await srv.close(); }
  });
});
