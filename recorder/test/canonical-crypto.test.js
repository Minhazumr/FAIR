'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  GENESIS_PREV_HASH,
  canonicalizeJson,
  sha256Prefixed,
  computeEventHash,
  computeReceiptPayload,
  loadOrCreateKeyPair,
  signPartyReceipt,
  verifyPartyReceipt,
  verifyReceiptBundle,
} = require('../src');

const EXAMPLES_DIR = path.resolve(__dirname, '../../docs/schemas/examples');

test('canonicalizeJson matches RFC 8785 rule vectors in docs/schemas/examples/canonical-rule-vectors.json', () => {
  const vectorsDoc = JSON.parse(
    fs.readFileSync(path.join(EXAMPLES_DIR, 'canonical-rule-vectors.json'), 'utf8')
  );
  for (const vec of vectorsDoc.vectors) {
    const canonical = canonicalizeJson(vec.rule_parameters);
    assert.equal(canonical, vec.canonical_json);
    assert.equal(sha256Prefixed(canonical), vec.rule_version);
  }
});

test('canonicalizeJson matches RFC 8785 JCS golden vectors in docs/schemas/examples/canonical-jcs-vectors.json', () => {
  const vectorsDoc = JSON.parse(
    fs.readFileSync(path.join(EXAMPLES_DIR, 'canonical-jcs-vectors.json'), 'utf8')
  );
  assert.equal(vectorsDoc.vectors.length >= 4, true);
  for (const vec of vectorsDoc.vectors) {
    const canonical = canonicalizeJson(vec.input);
    assert.equal(canonical, vec.canonical_json, `Failed canonical_json for ${vec.name}`);
    assert.equal(sha256Prefixed(canonical), vec.sha256, `Failed sha256 for ${vec.name}`);
  }
});

test('canonicalizeJson handles -0, nested key sorting, arrays, and omits undefined properties', () => {
  const input = {
    z: [1, undefined, -0, { b: 2, a: 1 }],
    a: 'hello',
    skip: undefined,
  };
  assert.equal(canonicalizeJson(input), '{"a":"hello","z":[1,null,0,{"a":1,"b":2}]}');
  assert.throws(() => canonicalizeJson({ bad: Number.NaN }), TypeError);
});

test('computeEventHash matches docs/schemas/examples/recorder-event.example.json', () => {
  const exampleEvent = JSON.parse(
    fs.readFileSync(path.join(EXAMPLES_DIR, 'recorder-event.example.json'), 'utf8')
  );
  assert.equal(exampleEvent.prev_hash, GENESIS_PREV_HASH);
  assert.equal(computeEventHash(exampleEvent), exampleEvent.event_hash);
});

test('computeReceiptPayload and verifyPartyReceipt match docs/schemas/examples/receipt-proof.example.json', () => {
  const bundle = JSON.parse(
    fs.readFileSync(path.join(EXAMPLES_DIR, 'receipt-proof.example.json'), 'utf8')
  );
  for (const role of ['party_a', 'party_b']) {
    const receipt = bundle[`${role}_receipt`];
    const { payloadHash } = computeReceiptPayload({
      commitment_id: bundle.commitment_id,
      event_hash: bundle.event_hash,
      event_id: bundle.event_id,
      event_type: bundle.event_type,
      issued_at: bundle.issued_at,
      party_id: receipt.party_id,
      receipt_id: receipt.receipt_id,
      role: receipt.role,
      seq: bundle.seq,
    });
    assert.equal(payloadHash, receipt.payload_hash);

    const check = verifyPartyReceipt({
      recorder_pub_key: bundle.recorder_pub_key,
      receipt,
      bundleFields: bundle,
    });
    assert.equal(check.valid, true, check.reason);
  }
});

test('loadOrCreateKeyPair persists key file and reloads identical Ed25519 keypair', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-rec-key-'));
  try {
    const keyPath = path.join(tmpDir, 'recorder-key.json');
    const kp1 = loadOrCreateKeyPair({ keyPath });
    assert.match(kp1.publicKeyHex, /^[0-9a-f]{64}$/);
    assert.equal(fs.existsSync(keyPath), true);

    const kp2 = loadOrCreateKeyPair({ keyPath });
    assert.equal(kp2.publicKeyHex, kp1.publicKeyHex);

    const seed = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const kpDet1 = loadOrCreateKeyPair({ keySeed: seed });
    const kpDet2 = loadOrCreateKeyPair({ keySeed: seed });
    assert.equal(kpDet1.publicKeyHex, kpDet2.publicKeyHex);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Workstream (a): signPartyReceipt emits alg_id ed25519, legacy receipts without alg_id verify, unknown alg_id rejected', () => {
  const seed = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  const kp = loadOrCreateKeyPair({ keySeed: seed });
  const bundleFields = {
    schema_version: '1.0.0',
    event_id: 'evt_alg_test_0001',
    seq: 1,
    commitment_id: 'cmt_alg_test_0001',
    event_type: 'COMMITMENT_CREATED',
    event_hash: `sha256:${'a'.repeat(64)}`,
    issued_at: '2026-12-10T00:00:00.000Z',
    recorder_pub_key: kp.publicKeyHex,
  };

  const partyAReceipt = signPartyReceipt({
    privateKey: kp.privateKey,
    commitment_id: bundleFields.commitment_id,
    event_hash: bundleFields.event_hash,
    event_id: bundleFields.event_id,
    event_type: bundleFields.event_type,
    issued_at: bundleFields.issued_at,
    party_id: 'simdev_party_a_0001',
    receipt_id: 'rcpt_00000001_a',
    role: 'party_a',
    seq: bundleFields.seq,
  });
  const partyBReceipt = signPartyReceipt({
    privateKey: kp.privateKey,
    commitment_id: bundleFields.commitment_id,
    event_hash: bundleFields.event_hash,
    event_id: bundleFields.event_id,
    event_type: bundleFields.event_type,
    issued_at: bundleFields.issued_at,
    party_id: 'simdev_party_b_0002',
    receipt_id: 'rcpt_00000001_b',
    role: 'party_b',
    seq: bundleFields.seq,
  });

  // Newly signed receipts emit alg_id: 'ed25519' and preserve 9-field payload_hash
  assert.equal(partyAReceipt.alg_id, 'ed25519');
  assert.equal(partyBReceipt.alg_id, 'ed25519');
  const { payloadHash: expected9FieldHash } = computeReceiptPayload({
    commitment_id: bundleFields.commitment_id,
    event_hash: bundleFields.event_hash,
    event_id: bundleFields.event_id,
    event_type: bundleFields.event_type,
    issued_at: bundleFields.issued_at,
    party_id: partyAReceipt.party_id,
    receipt_id: partyAReceipt.receipt_id,
    role: partyAReceipt.role,
    seq: bundleFields.seq,
  });
  assert.equal(partyAReceipt.payload_hash, expected9FieldHash);

  const validCheck = verifyPartyReceipt({
    recorder_pub_key: kp.publicKeyHex,
    receipt: partyAReceipt,
    bundleFields,
  });
  assert.equal(validCheck.valid, true);

  // Legacy receipt omitting alg_id still verifies via default 'ed25519'
  const legacyReceiptA = { ...partyAReceipt };
  delete legacyReceiptA.alg_id;
  const legacyReceiptB = { ...partyBReceipt };
  delete legacyReceiptB.alg_id;
  assert.equal(
    verifyPartyReceipt({
      recorder_pub_key: kp.publicKeyHex,
      receipt: legacyReceiptA,
      bundleFields,
    }).valid,
    true
  );
  const legacyBundleCheck = verifyReceiptBundle({
    ...bundleFields,
    party_a_receipt: legacyReceiptA,
    party_b_receipt: legacyReceiptB,
    merkle_proof: null,
    ots_anchor: null,
  });
  assert.equal(legacyBundleCheck.valid, true);

  // Unknown alg_id (e.g. 'rsa2048' or null) rejected deterministically
  for (const badAlg of ['rsa2048', 'ml-dsa-65', '', null, 123]) {
    const badReceipt = { ...partyAReceipt, alg_id: badAlg };
    const badPartyCheck = verifyPartyReceipt({
      recorder_pub_key: kp.publicKeyHex,
      receipt: badReceipt,
      bundleFields,
    });
    assert.equal(badPartyCheck.valid, false);
    assert.match(badPartyCheck.reason, /alg_id/);

    const badBundleCheck = verifyReceiptBundle({
      ...bundleFields,
      party_a_receipt: badReceipt,
      party_b_receipt: partyBReceipt,
      merkle_proof: null,
      ots_anchor: null,
    });
    assert.equal(badBundleCheck.valid, false);
    assert.equal(badBundleCheck.party_a_signature_valid, false);
    assert.equal(badBundleCheck.party_b_signature_valid, true);
  }
});

test('canonicalizeJson rejects lone surrogates, non-plain objects, circular and over-deep input', () => {
  const { validateEventCreateRequest, ValidationError } = require('../src');
  // Lone surrogates are reachable via JSON.parse('"\ud800"') and are not
  // valid RFC 8785 input; valid surrogate pairs still pass.
  assert.throws(() => canonicalizeJson(JSON.parse('"\\ud800"')), /lone surrogates/);
  assert.throws(() => canonicalizeJson({ [JSON.parse('"\\udc00"')]: 1 }), /lone surrogates/);
  assert.equal(canonicalizeJson('\u{1F600}'), '"\u{1F600}"');
  // Non-plain objects previously collapsed to "{}" when hashed while
  // JSON.stringify stored something else, breaking chain re-verification.
  for (const bad of [new Date(0), new Map([['a', 1]]), new Set([1]), Buffer.from([1])]) {
    assert.throws(() => canonicalizeJson({ v: bad }), /plain objects/);
  }
  assert.equal(canonicalizeJson(Object.assign(Object.create(null), { a: 1 })), '{"a":1}');
  const circular = { a: 1 };
  circular.self = circular;
  assert.throws(() => canonicalizeJson(circular), /circular/);
  const shared = { x: 1 };
  assert.equal(canonicalizeJson({ p: shared, q: shared }), '{"p":{"x":1},"q":{"x":1}}');
  let deep = 1;
  for (let i = 0; i < 600; i += 1) deep = [deep];
  assert.throws(() => canonicalizeJson(deep), /maximum depth/);
  assert.throws(() => canonicalizeJson(Object.assign([1], { x: 2 })), /custom properties on arrays/);
  // Recorder payload validation surfaces these as 400 ValidationError,
  // not a 500 inside the append transaction.
  const base = {
    commitment_id: 'commitment_1',
    event_type: 'COMMITMENT_CREATED',
    actor_id: 'party_a_1',
    party_a_id: 'party_a_1',
    party_b_id: 'party_b_1',
    party_a_pub_key: 'a'.repeat(64),
    party_b_pub_key: 'b'.repeat(64),
    rule_version: 'sha256:' + 'c'.repeat(64),
    occurred_at: '2026-12-21T00:00:00.000Z',
  };
  for (const payload of [
    { to_state: 'CREATED', note: JSON.parse('"\\ud800"') },
    { to_state: 'CREATED', when: new Date(0) },
    { to_state: 'CREATED', nested: deep },
  ]) {
    assert.throws(
      () => validateEventCreateRequest({ ...base, payload }),
      (err) => err instanceof ValidationError && err.statusCode === 400
    );
  }
  validateEventCreateRequest({ ...base, payload: { to_state: 'CREATED', note: 'ok \u{1F600}' } });
});
