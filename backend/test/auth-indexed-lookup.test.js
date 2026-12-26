'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { createAuthenticator, parseEmbeddedKeyId } = require('../src/common/auth');

function req(key) {
  return { headers: { 'x-api-key': key } };
}

test('generated key embeds key_id and authenticates via indexed path', () => {
  const auth = createAuthenticator();
  const issued = auth.createKey({ role: 'client' });
  assert.equal(parseEmbeddedKeyId(issued.api_key), issued.key_id);
  const result = auth.authenticate(req(issued.api_key));
  assert.equal(result.entries.length, 1);
  assert.equal(result.entries[0].key_id, issued.key_id);
});

test('tampered secret and unknown embedded id are rejected', () => {
  const auth = createAuthenticator();
  const issued = auth.createKey({ role: 'client' });
  const tampered = issued.api_key.replace(/[0-9a-f]$/, (c) => (c === '0' ? '1' : '0'));
  assert.throws(() => auth.authenticate(req(tampered)), /Invalid API key/);
  const unknown = `fair_k_key_${'0'.repeat(24)}.${'a'.repeat(48)}`;
  assert.throws(() => auth.authenticate(req(unknown)), /Invalid API key/);
});

test('revoked generated key reports revoked, not invalid', () => {
  const auth = createAuthenticator();
  const issued = auth.createKey({ role: 'service' });
  auth.revokeKey(issued.key_id, 'test');
  assert.throws(() => auth.authenticate(req(issued.api_key)), /revoked/);
});

test('legacy supplied/bootstrap keys still authenticate via full scan', () => {
  const auth = createAuthenticator({ client: ['legacy-secret-key-1'] });
  const result = auth.authenticate(req('legacy-secret-key-1'));
  assert.equal(result.entries.length, 1);
  assert.throws(() => auth.authenticate(req('legacy-secret-key-2')), /Invalid API key/);
});

test('same legacy key under two roles still returns both entries', () => {
  const auth = createAuthenticator();
  auth.createKey({ key: 'shared-legacy-key', role: 'client' });
  auth.createKey({ key: 'shared-legacy-key', role: 'service' });
  const result = auth.authenticate(req('shared-legacy-key'));
  assert.equal(result.entries.length, 2);
});
