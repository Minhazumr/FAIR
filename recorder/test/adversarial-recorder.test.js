'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const {
  createRecorder,
  createOtsClient,
  verifyReceiptBundle,
  canonicalizeJson,
  sha256Prefixed,
  RecorderError,
} = require('../src');
const {
  canonicalize: backendCanonicalize,
  hashCanonicalJson: backendHashCanonicalJson,
} = require('../../backend/src/common/canonical-json');

function makeEventReq(overrides = {}) {
  return {
    commitment_id: 'cmt_rec_adv_0001',
    event_type: 'COMMITMENT_CREATED',
    actor_id: 'simdev_party_a_0001',
    party_a_id: 'simdev_party_a_0001',
    party_b_id: 'simdev_party_b_0002',
    party_a_pub_key: 'a'.repeat(64),
    party_b_pub_key: 'b'.repeat(64),
    rule_version: `sha256:${'d'.repeat(64)}`,
    payload: {
      from_state: null,
      to_state: 'CREATED',
      vertical: 'textbook_exchange',
      vertical_outcome: null,
    },
    occurred_at: new Date().toISOString(),
    ...overrides,
  };
}

function buildPendingCalendarOps(calendarUrl = 'https://testnet.calendar.opentimestamps.org') {
  const uriBytes = Buffer.from(calendarUrl, 'utf8');
  return Buffer.concat([
    Buffer.from([0xf1, 0x04]),
    Buffer.from('12345678', 'hex'),
    Buffer.from([0x08]),
    Buffer.from([0x00]),
    Buffer.from('83dfe30d2ef90c8e', 'hex'),
    Buffer.from([uriBytes.length + 1, uriBytes.length]),
    uriBytes,
  ]);
}

test('H-08: SQLite triggers block batches/upgrades tampering and startup detects missing/truncated DB or raw event tampering', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-adv-h08-'));
  const dbPath = path.join(tmpDir, 'recorder.db');
  const rootsFilePath = path.join(tmpDir, 'recorder-roots.jsonl');

  const rec = createRecorder({
    dbPath,
    rootsFilePath,
    otsMode: 'mock_calendar',
    allowMockOts: true,
  });

  try {
    rec.appendEvent(makeEventReq({ event_id: 'evt_adv_h08_0001' }));
    const batch = await rec.runBatch();

    rec._db
      .prepare(
        "INSERT INTO batch_attestation_upgrades (batch_id, ots_status, ots_proof_base64, bitcoin_block_height, ots_anchored_at, ots_file_path, created_at) VALUES (?, 'anchored', 'AAAA', 850000, '2026-12-09T00:00:00Z', NULL, '2026-12-09T00:00:00Z')"
      )
      .run(batch.batch_id);

    // prevent_batches_update trigger
    assert.throws(
      () =>
        rec._db
          .prepare('UPDATE batches SET merkle_root = ? WHERE batch_id = ?')
          .run(`sha256:${'f'.repeat(64)}`, batch.batch_id),
      /append-only/
    );

    // prevent_batch_upgrades_update & prevent_batch_upgrades_delete triggers
    assert.throws(
      () =>
        rec._db
          .prepare('UPDATE batch_attestation_upgrades SET bitcoin_block_height = 1 WHERE batch_id = ?')
          .run(batch.batch_id),
      /append-only/
    );
    assert.throws(
      () =>
        rec._db
          .prepare('DELETE FROM batch_attestation_upgrades WHERE batch_id = ?')
          .run(batch.batch_id),
      /append-only/
    );
  } finally {
    rec.close();
  }

  // Truncating recorder.db to 0 bytes while recorder-roots.jsonl exists -> CHAIN_INTEGRITY_ERROR
  fs.truncateSync(dbPath, 0);
  assert.throws(
    () => createRecorder({ dbPath, rootsFilePath }),
    (err) => err instanceof RecorderError && err.errorCode === 'CHAIN_INTEGRITY_ERROR'
  );

  // Deleting recorder.db while recorder-roots.jsonl exists -> CHAIN_INTEGRITY_ERROR
  fs.unlinkSync(dbPath);
  assert.throws(
    () => createRecorder({ dbPath, rootsFilePath }),
    (err) => err instanceof RecorderError && err.errorCode === 'CHAIN_INTEGRITY_ERROR'
  );

  // Tampering event row via raw DB handle (bypassing triggers) -> startup CHAIN_INTEGRITY_ERROR
  const db2Path = path.join(tmpDir, 'recorder-tamper.db');
  const rec2 = createRecorder({ dbPath: db2Path, rootsFilePath: null });
  rec2.appendEvent(makeEventReq({ event_id: 'evt_adv_tamper_01' }));
  rec2.close();

  const rawDb = new DatabaseSync(db2Path);
  rawDb.exec('DROP TRIGGER prevent_events_update');
  rawDb.exec(
    "UPDATE events SET actor_id = 'simdev_attacker_9999' WHERE event_id = 'evt_adv_tamper_01'"
  );
  rawDb.close();

  assert.throws(
    () => createRecorder({ dbPath: db2Path, rootsFilePath: null }),
    (err) => err instanceof RecorderError && err.errorCode === 'CHAIN_INTEGRITY_ERROR'
  );

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('H-05: verifyReceiptBundle with requireAnchored=true rejects mock, pending, and spoofed anchored proofs', async () => {
  // 1. Mock batched bundle fails requireAnchored: true
  const mockRec = createRecorder({
    dbPath: ':memory:',
    otsMode: 'mock_calendar',
    allowMockOts: true,
  });
  try {
    const { event } = mockRec.appendEvent(makeEventReq({ event_id: 'evt_adv_mock_0001' }));
    await mockRec.runBatch({ mode: 'mock_calendar' });
    const mockBatched = mockRec.getReceipts(event.event_id);

    assert.equal(verifyReceiptBundle(mockBatched, { requireBatched: true }).valid, true);
    const mockAnchoredCheck = verifyReceiptBundle(mockBatched, { requireAnchored: true });
    assert.equal(mockAnchoredCheck.valid, false);
    assert.equal(mockAnchoredCheck.ots_anchor_valid, false);
  } finally {
    mockRec.close();
  }

  // 2. Real pending testnet bundle fails requireAnchored: true, and spoofed anchored fields fail
  const pendingRec = createRecorder({
    dbPath: ':memory:',
    otsMode: 'testnet',
    otsTransport: {
      async submitDigest() {
        return buildPendingCalendarOps('https://testnet.calendar.opentimestamps.org');
      },
      async fetchTimestamp() {
        return null;
      },
    },
  });
  try {
    const { event } = pendingRec.appendEvent(makeEventReq({ event_id: 'evt_adv_pend_0001' }));
    await pendingRec.runBatch({ mode: 'testnet' });
    const pendingBatched = pendingRec.getReceipts(event.event_id);

    assert.equal(pendingBatched.ots_anchor.status, 'pending');
    assert.equal(verifyReceiptBundle(pendingBatched, { requireBatched: true }).valid, true);

    const pendingAnchoredCheck = verifyReceiptBundle(pendingBatched, { requireAnchored: true });
    assert.equal(pendingAnchoredCheck.valid, false);
    assert.equal(pendingAnchoredCheck.ots_anchor_valid, false);

    // Spoof status='anchored' without bitcoin_block_height
    const fakeNoHeight = structuredClone(pendingBatched);
    fakeNoHeight.ots_anchor.status = 'anchored';
    fakeNoHeight.ots_anchor.bitcoin_block_height = null;
    const noHeightCheck = verifyReceiptBundle(fakeNoHeight, { requireAnchored: true });
    assert.equal(noHeightCheck.valid, false);
    assert.equal(noHeightCheck.ots_anchor_valid, false);

    // Spoof status='anchored' with fake bitcoin_block_height but .ots bytes only have PendingAttestation
    const fakeNoBtcBytes = structuredClone(pendingBatched);
    fakeNoBtcBytes.ots_anchor.status = 'anchored';
    fakeNoBtcBytes.ots_anchor.bitcoin_block_height = 850000;
    const noBtcBytesCheck = verifyReceiptBundle(fakeNoBtcBytes, { requireAnchored: true });
    assert.equal(noBtcBytesCheck.valid, false);
    assert.equal(noBtcBytesCheck.ots_anchor_valid, false);
  } finally {
    pendingRec.close();
  }
});

test('H-07: createOtsClient and recorder.runBatch reject non-allowlisted calendar URLs with CALENDAR_URL_NOT_ALLOWED', async () => {
  const otsClient = createOtsClient({
    defaultMode: 'testnet',
    otsTransport: null,
  });

  await assert.rejects(
    () =>
      otsClient.anchor({
        batchId: 'batch_adv_ssrf_001',
        merkleRoot: `sha256:${'a'.repeat(64)}`,
        mode: 'testnet',
        calendarUrl: 'http://169.254.169.254/latest/meta-data/',
      }),
    (err) => err instanceof RecorderError && err.errorCode === 'CALENDAR_URL_NOT_ALLOWED'
  );

  await assert.rejects(
    () =>
      otsClient.upgrade({
        otsBytes: Buffer.from('00', 'hex'),
        calendarUrl: 'https://attacker.evil.example',
      }),
    (err) => err instanceof RecorderError && err.errorCode === 'CALENDAR_URL_NOT_ALLOWED'
  );

  const rec = createRecorder({ dbPath: ':memory:', otsMode: 'testnet' });
  try {
    rec.appendEvent(makeEventReq({ event_id: 'evt_adv_ssrf_0001' }));
    await assert.rejects(
      () => rec.runBatch({ mode: 'testnet', calendarUrl: 'https://evil-calendar.invalid' }),
      (err) => err instanceof RecorderError && err.errorCode === 'CALENDAR_URL_NOT_ALLOWED'
    );
  } finally {
    rec.close();
  }
});

test('H-13: recorder.appendEvent rejects backdated/future occurred_at and server-stamps valid events', () => {
  const fixedNow = new Date('2026-12-09T12:00:00.000Z');
  const rec = createRecorder({
    dbPath: ':memory:',
    now: () => fixedNow,
    occurredAtSkewMs: 300000,
  });
  try {
    assert.throws(
      () => rec.appendEvent(makeEventReq({ event_id: 'evt_adv_back_01', occurred_at: '2020-01-01T00:00:00Z' })),
      (err) => err instanceof RecorderError && err.errorCode === 'OCCURRED_AT_OUT_OF_WINDOW'
    );
    assert.throws(
      () => rec.appendEvent(makeEventReq({ event_id: 'evt_adv_fut_01', occurred_at: '2099-01-01T00:00:00Z' })),
      (err) => err instanceof RecorderError && err.errorCode === 'OCCURRED_AT_OUT_OF_WINDOW'
    );

    const claimed = '2026-12-09T11:57:30.000Z';
    const { event } = rec.appendEvent(makeEventReq({ event_id: 'evt_adv_ok_01', occurred_at: claimed }));
    assert.equal(event.occurred_at, fixedNow.toISOString());
    assert.equal(event.payload.occurred_at_claimed, claimed);
  } finally {
    rec.close();
  }
});

test('H-16: cross-implementation differential JCS test between recorder/src/canonical.js and backend/src/common/canonical-json.js', () => {
  const vectors = [
    null,
    true,
    false,
    0,
    -0,
    42,
    -42,
    23.7330001,
    90.39290000000001,
    1e-25,
    -1.23456789e-15,
    1e21,
    1e-7,
    Number.MAX_SAFE_INTEGER,
    Number.MIN_SAFE_INTEGER,
    '',
    'hello\n"world"\\slash',
    'বাংলা টেক্সটবুক',
    '日本語テスト🔑🚀',
    [],
    [1, -0, null, true, false, 'a', undefined],
    {},
    { z: 1, a: 2, m: 3 },
    { a: undefined, b: 1, c: { y: -0, x: 1e-12 } },
    { '🔑': 1, '\uFF01': 2, a: 3, বাংলা: 4, 日本語: 5, A: 6, '0': 7 },
    { nested: [{ b: 2, a: 1 }, { d: [true, false, null, -0, 3.141592653589793], c: 'ok' }] },
    { lat: 23.733, lon: 90.3929, accuracy_meters: 0.0, negativeZero: -0 },
    { '\ud83d\ude00': 'emoji', '\ue000': 'pua', '\u007f': 'del', ' ': 'space' },
    { rule_id: 'rule_textbook_exchange', proximity_threshold_meters: 50, vertical_params: { a: true, b: 1, c: 'x' } },
  ];

  // Add deterministic pseudo-random fuzzed objects to exceed 30+ test cases
  let seed = 0x13579bdf;
  const nextRand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0xffffffff;
  };
  for (let i = 0; i < 15; i += 1) {
    vectors.push({
      [`k_${i}_z`]: nextRand() * 1000 - 500,
      [`k_${i}_a`]: i % 2 === 0 ? -0 : i,
      [`k_${i}_বাংলা`]: `val_${i}_${Math.floor(nextRand() * 100)}`,
      [`k_${i}_arr`]: [nextRand(), null, i % 3 === 0, { inner_b: 2, inner_a: 1 }],
      [`k_${i}_undef`]: i % 2 === 0 ? undefined : 'present',
    });
  }

  assert.ok(vectors.length >= 30);
  for (let i = 0; i < vectors.length; i += 1) {
    const val = vectors[i];
    const recJson = canonicalizeJson(val);
    const beJson = backendCanonicalize(val);
    assert.equal(beJson, recJson, `Canonical JSON mismatch at vector index ${i}`);

    const recBuf = Buffer.from(recJson, 'utf8');
    const beBuf = Buffer.from(beJson, 'utf8');
    assert.equal(Buffer.compare(recBuf, beBuf), 0, `UTF-8 byte mismatch at vector index ${i}`);

    assert.equal(
      backendHashCanonicalJson(val),
      sha256Prefixed(recJson),
      `SHA-256 hash mismatch at vector index ${i}`
    );
  }
});

test('H-05 & OTS parser hardening: rejects deep 0xff fork DoS and mismatched bitcoin_block_height', async () => {
  const { OTS_MAGIC_HEADER, frameOtsProof, parseOtsProof } = require('../src');

  // Deeply nested 0xff forks (depth > 32) must fail gracefully without stack overflow
  const rootBuf = Buffer.alloc(32, 0xab);
  const deepForks = Buffer.concat([Buffer.alloc(200, 0xff), Buffer.from([0x00]), Buffer.from('0588960d73d71901', 'hex'), Buffer.from([1, 1])]);
  const deepOts = frameOtsProof(rootBuf, deepForks);
  const parsedDeep = parseOtsProof(deepOts);
  assert.equal(parsedDeep.valid, false);
  assert.match(parsedDeep.error, /maximum depth/);

  // Real bitcoin attestation at height 850000 in OTS bytes, but artifact claims height 999999 -> must fail
  const recorder = createRecorder({ dbPath: ':memory:', otsMode: 'mock_calendar', allowMockOts: true });
  try {
    const req = makeEventReq({ event_id: 'evt_adv_height_01' });
    recorder.appendEvent(req);
    await recorder.runBatch({ mode: 'mock_calendar' });
    const bundle = recorder.getReceipts(req.event_id);

    const merkleBytes = Buffer.from(bundle.merkle_proof.merkle_root.slice(7), 'hex');
    const btcAtt = Buffer.concat([
      Buffer.from([0x00]),
      Buffer.from('0588960d73d71901', 'hex'),
      Buffer.from([0x03, 0x90, 0xf0, 0x33]), // varuint 850000 = 0x0cf850 -> varuint bytes: 0xd0 0xf0 0x33 -> len 3
    ]);
    // Encode 850000 properly via varuint: 850000 & 0x7f = 0x50 | 0x80 = 0xd0; (850000 >> 7) = 6640 -> &0x7f=0x70|0x80=0xf0; >>7 = 51 = 0x33
    const btcOts = frameOtsProof(merkleBytes, Buffer.concat([
      Buffer.from([0x00]),
      Buffer.from('0588960d73d71901', 'hex'),
      Buffer.from([0x03, 0xd0, 0xf0, 0x33]),
    ]));
    const spoofedHeightBundle = structuredClone(bundle);
    spoofedHeightBundle.ots_anchor.mode = 'testnet';
    spoofedHeightBundle.ots_anchor.status = 'anchored';
    spoofedHeightBundle.ots_anchor.calendar_url = 'https://testnet.calendar.opentimestamps.org';
    spoofedHeightBundle.ots_anchor.bitcoin_block_height = 999999;
    spoofedHeightBundle.ots_anchor.ots_proof_base64 = btcOts.toString('base64');

    const check = verifyReceiptBundle(spoofedHeightBundle, {
      requireAnchored: true,
      expectedRecorderPubKey: recorder.recorderPubKey,
    });
    assert.equal(check.valid, false);
    assert.equal(check.ots_anchor_valid, false);
    assert.ok(check.errors.some((e) => e.includes('matching bitcoin_block_height')));
  } finally {
    recorder.close();
  }
});
