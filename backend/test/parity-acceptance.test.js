'use strict';

/**
 * FAIR (d) parity acceptance tests (Chats row1328 slot, joint order step d).
 * Pins parity that EXISTS today so it cannot regress silently, and names
 * parity that does NOT exist yet as todo tests tied to the gap report
 * (packet README). A todo turning green is the signal to promote it.
 * No production behaviour is changed by this file.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const backendCanonical = require('../src/common/canonical-json');
const recorderCanonical = require('../../recorder/src/canonical');
const { writeFileAtomicSync } = require('../../recorder/src/atomic-write');
const { VALID_SCOPES, DEFAULT_ROLE_SCOPES } = require('../src/common/auth');

describe('parity: canonical JSON backend vs recorder (H-16)', () => {
  it('backend canonicalize IS the recorder implementation (single source)', () => {
    // backend/src/common/canonical-json.js re-exports recorder canonical;
    // threat-model H-16/D-08 "two divergent implementations" is stale.
    assert.equal(backendCanonical.canonicalize, recorderCanonical.canonicalizeJson);
  });

  it('float/unicode/key-order vectors agree byte-exact', () => {
    const vectors = [
      { b: 1, a: [1.5, -0, 1e21, 0.1] },
      { 'é': 'বাংলা', z: null, A: true },
      { nested: { y: [3, 2, 1], x: 'a"b\\c\nd' } },
      [9007199254740991, 5e-324, 1.7976931348623157e308],
    ];
    for (const v of vectors) {
      assert.equal(
        backendCanonical.canonicalize(v),
        recorderCanonical.canonicalizeJson(v),
      );
      assert.equal(
        backendCanonical.hashCanonicalJson(v),
        recorderCanonical.sha256Prefixed(recorderCanonical.canonicalizeJson(v)),
      );
    }
  });

  it('rejects lone surrogates and non-plain objects on both surfaces', () => {
    assert.throws(() => backendCanonical.canonicalize('\ud800'), TypeError);
    assert.throws(() => recorderCanonical.canonicalizeJson(new Date(0)), TypeError);
    assert.throws(() => backendCanonical.canonicalize({ x: 1n }), TypeError);
  });
});

describe('parity: secret file mode (Gemini pre-push check, row1329)', () => {
  it('writeFileAtomicSync mode 0o600 lands 0600 even over a 0644 file', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-parity-mode-'));
    try {
      const secret = path.join(dir, 'secret.key');
      fs.writeFileSync(secret, 'old\n', { mode: 0o644 });
      writeFileAtomicSync(secret, 'new\n', { mode: 0o600 });
      assert.equal(fs.statSync(secret).mode & 0o777, 0o600);
      assert.equal(fs.readFileSync(secret, 'utf8'), 'new\n');
      const proof = path.join(dir, 'proof.ots');
      writeFileAtomicSync(proof, Buffer.from([1, 2, 3]));
      assert.equal(fs.statSync(proof).mode & 0o777, 0o644 & ~process.umask());
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('parity: auth scope surface (pinned, gaps in report)', () => {
  it('every default role scope is a valid scope; admin lacks events:write', () => {
    for (const scopes of Object.values(DEFAULT_ROLE_SCOPES)) {
      for (const s of scopes) assert.ok(VALID_SCOPES.includes(s), s);
    }
    // Pinned asymmetry: POST /recorder/events is service-only
    // (app.js recorder:events:write); admin defaults omit it.
    assert.ok(!DEFAULT_ROLE_SCOPES.admin.includes('recorder:events:write'));
    assert.ok(DEFAULT_ROLE_SCOPES.service.includes('recorder:events:write'));
  });

  it('login/mandate scopes from the design do not exist in production yet', () => {
    for (const s of ['score:read', 'commitment:create', 'checkin:write']) {
      assert.ok(!VALID_SCOPES.includes(s), s);
    }
  });
});

// --- Parity that does not exist yet: promotion criteria, not failures. ---
describe('parity: agent mandate surface (design vs production)', () => {
  it.todo('GET /.well-known/fair-login.json discovery in production');
  it.todo('POST /api/v1/login/grant|token|revoke + GET /login/grants (H-02 gated)');
  // Promoted 2026-12-25 (row1332): party binding enforced, see party-binding.test.js.
  // Remaining: user/agent binding beyond party (H-02 gated).
  // Promoted 2026-12-25 (row1335): key expiry + audit events, see key-expiry-audit.test.js.
  // Remaining: per-task caps (H-02) and anchoring audit events in the Recorder.
  it.todo('per-task caps enforced server-side (H-02 gated)');
  it.todo('auth audit events anchored in Recorder (currently auth_audit_events table)');
  it.todo('sim canonicalizer unified with recorder (sim/src/schema-validator.js)');
  it.todo('mock recorder validation parity with live recorder validator');
});
