'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  createRecorder,
  GENESIS_PREV_HASH,
  computeEventHash,
  keyPairFromSeed,
  signPartyReceipt,
  verifyEventChain,
  verifyReceiptBundle,
  RecorderError,
  ValidationError,
  ConflictError,
} = require('../src');

function makeEventReq(overrides = {}) {
  return {
    commitment_id: 'cmt_textbook_0001',
    event_type: 'COMMITMENT_CREATED',
    actor_id: 'simdev_party_a_0001',
    party_a_id: 'simdev_party_a_0001',
    party_b_id: 'simdev_party_b_0002',
    party_a_pub_key: 'a'.repeat(64),
    party_b_pub_key: 'b'.repeat(64),
    rule_version: 'sha256:d7e697f22e1a8b2a83a68474d6f862fbf12369717c3bbccd2a5ef3212d6cb64b',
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

test('appendEvent enforces monotonic seq, SHA-256 hash chaining, and synchronous dual-party receipts', () => {
  const recorder = createRecorder({ dbPath: ':memory:' });
  try {
    const r1 = recorder.appendEvent(makeEventReq({ event_id: 'evt_00000001' }));
    assert.equal(r1.event.seq, 1);
    assert.equal(r1.event.prev_hash, GENESIS_PREV_HASH);
    assert.match(r1.event.event_hash, /^sha256:[0-9a-f]{64}$/);
    assert.equal(r1.receipts.merkle_proof, null);
    assert.equal(r1.receipts.ots_anchor, null);
    assert.equal(r1.receipts.party_a_receipt.role, 'party_a');
    assert.equal(r1.receipts.party_b_receipt.role, 'party_b');

    const v1 = verifyReceiptBundle(r1.receipts);
    assert.equal(v1.valid, true);
    assert.equal(v1.party_a_signature_valid, true);
    assert.equal(v1.party_b_signature_valid, true);
    assert.equal(v1.merkle_proof_valid, null);
    assert.equal(v1.ots_anchor_valid, null);

    const r2 = recorder.appendEvent(
      makeEventReq({
        event_id: 'evt_00000002',
        event_type: 'ANCHOR_DROPPED',
        occurred_at: new Date().toISOString(),
        payload: { from_state: 'CREATED', to_state: 'ANCHOR_DROPPED' },
      })
    );
    assert.equal(r2.event.seq, 2);
    assert.equal(r2.event.prev_hash, r1.event.event_hash);

    const r3 = recorder.appendEvent(
      makeEventReq({
        commitment_id: 'cmt_equip_0002',
        event_type: 'COMMITMENT_CREATED',
        occurred_at: new Date().toISOString(),
      })
    );
    assert.equal(r3.event.seq, 3);
    assert.equal(r3.event.prev_hash, r2.event.event_hash);
    assert.match(r3.event.event_id, /^evt_00000003_[0-9a-f]{8}$/);

    const chainCheck = recorder.verifyChain();
    assert.equal(chainCheck.valid, true);
    assert.equal(chainCheck.checked_count, 3);
    assert.equal(chainCheck.broken_at_seq, null);

    const cmt1Events = recorder.listEventsByCommitment('cmt_textbook_0001');
    assert.equal(cmt1Events.length, 2);
    assert.deepEqual(cmt1Events.map((e) => e.seq), [1, 2]);

    assert.equal(recorder.getReceipts('evt_nonexistent'), null);
    assert.deepEqual(recorder.getReceipts('evt_00000001'), r1.receipts);
  } finally {
    recorder.close();
  }
});

test('appendEvent rejects duplicate event_id with ConflictError without creating seq gaps', () => {
  const recorder = createRecorder({ dbPath: ':memory:' });
  try {
    recorder.appendEvent(makeEventReq({ event_id: 'evt_dup_0001' }));
    assert.throws(
      () => recorder.appendEvent(makeEventReq({ event_id: 'evt_dup_0001' })),
      ConflictError
    );
    const second = recorder.appendEvent(makeEventReq({ event_id: 'evt_unique_002' }));
    assert.equal(second.event.seq, 2);
    assert.equal(recorder.verifyChain().valid, true);
  } finally {
    recorder.close();
  }
});

test('appendEvent rejects invalid request fields with ValidationError', () => {
  const recorder = createRecorder({ dbPath: ':memory:' });
  try {
    assert.throws(() => recorder.appendEvent({}), ValidationError);
    assert.throws(
      () => recorder.appendEvent(makeEventReq({ extra_field: 'nope' })),
      ValidationError
    );
    assert.throws(
      () => recorder.appendEvent(makeEventReq({ event_type: 'UNKNOWN_EVENT' })),
      ValidationError
    );
    assert.throws(
      () => recorder.appendEvent(makeEventReq({ payload: { from_state: 'CREATED' } })),
      ValidationError
    );
  } finally {
    recorder.close();
  }
});

test('SQLite triggers enforce append-only immutability on events and receipts', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-rec-imm-'));
  const dbPath = path.join(tmpDir, 'recorder.db');
  const recorder = createRecorder({ dbPath, otsMode: 'mock_calendar', allowMockOts: true });
  try {
    const { event } = recorder.appendEvent(makeEventReq({ event_id: 'evt_immutable_1' }));
    const batch = await recorder.runBatch();
    recorder._db
      .prepare(
        "INSERT INTO batch_attestation_upgrades (batch_id, ots_status, ots_proof_base64, bitcoin_block_height, ots_anchored_at, ots_file_path, created_at) VALUES (?, 'anchored', 'AAAA', 1, '2026-12-09T00:00:00Z', NULL, '2026-12-09T00:00:00Z')"
      )
      .run(batch.batch_id);

    assert.throws(
      () => recorder._db.prepare("UPDATE events SET event_type = 'ABANDONED_EARLY' WHERE event_id = ?").run(event.event_id),
      /append-only/
    );
    assert.throws(
      () => recorder._db.prepare('DELETE FROM events WHERE event_id = ?').run(event.event_id),
      /append-only/
    );
    assert.throws(
      () => recorder._db.prepare("UPDATE receipts SET party_a_signature = '00' WHERE event_id = ?").run(event.event_id),
      /append-only/
    );
    assert.throws(
      () => recorder._db.prepare('DELETE FROM receipts WHERE event_id = ?').run(event.event_id),
      /append-only/
    );
    assert.throws(
      () => recorder._db.prepare("UPDATE batches SET status = 'tampered' WHERE batch_id = ?").run(batch.batch_id),
      /append-only/
    );
    assert.throws(
      () => recorder._db.prepare('DELETE FROM batches WHERE batch_id = ?').run(batch.batch_id),
      /append-only/
    );
    assert.throws(
      () => recorder._db.prepare("UPDATE batch_attestation_upgrades SET ots_status = 'tampered' WHERE batch_id = ?").run(batch.batch_id),
      /append-only/
    );
    assert.throws(
      () => recorder._db.prepare('DELETE FROM batch_attestation_upgrades WHERE batch_id = ?').run(batch.batch_id),
      /append-only/
    );
  } finally {
    recorder.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('verifyEventChain detects payload tampering, seq gaps, and broken prev_hash links', () => {
  const recorder = createRecorder({ dbPath: ':memory:' });
  try {
    const e1 = recorder.appendEvent(makeEventReq({ event_id: 'evt_chain_0001' })).event;
    const e2 = recorder.appendEvent(makeEventReq({ event_id: 'evt_chain_0002' })).event;
    const e3 = recorder.appendEvent(makeEventReq({ event_id: 'evt_chain_0003' })).event;

    assert.equal(verifyEventChain([e1, e2, e3]).valid, true);

    // Tamper payload in event 2
    const tamperedPayload = structuredClone(e2);
    tamperedPayload.payload.to_state = 'COMPLETED';
    const res1 = verifyEventChain([e1, tamperedPayload, e3]);
    assert.equal(res1.valid, false);
    assert.equal(res1.broken_at_seq, 2);

    // Tamper prev_hash in event 3
    const tamperedPrev = structuredClone(e3);
    tamperedPrev.prev_hash = GENESIS_PREV_HASH;
    const res2 = verifyEventChain([e1, e2, tamperedPrev]);
    assert.equal(res2.valid, false);
    assert.equal(res2.broken_at_seq, 3);

    // Missing seq 2
    const res3 = verifyEventChain([e1, e3]);
    assert.equal(res3.valid, false);
    assert.equal(res3.broken_at_seq, 3);
  } finally {
    recorder.close();
  }
});

test('H-13: appendEvent server-stamps occurred_at, preserves occurred_at_claimed, and enforces skew window', () => {
  const fixedNow = new Date('2026-12-09T12:00:00.000Z');
  const recorder = createRecorder({
    dbPath: ':memory:',
    now: () => fixedNow,
    occurredAtSkewMs: 300000,
  });

  try {
    const claimed = '2026-12-09T11:58:00.000Z';
    const res = recorder.appendEvent(makeEventReq({ event_id: 'evt_skew_ok', occurred_at: claimed }));
    assert.equal(res.event.occurred_at, fixedNow.toISOString());
    assert.equal(res.event.payload.occurred_at_claimed, claimed);

    // Outside 5-minute window -> 422 OCCURRED_AT_OUT_OF_WINDOW
    assert.throws(
      () => recorder.appendEvent(makeEventReq({ event_id: 'evt_skew_bad', occurred_at: '2026-12-09T11:50:00.000Z' })),
      (err) => err instanceof RecorderError && err.statusCode === 422 && err.errorCode === 'OCCURRED_AT_OUT_OF_WINDOW'
    );
  } finally {
    recorder.close();
  }

  // allowClientOccurredAt + allowOccurredAtSkew opt-out
  const optOut = createRecorder({
    dbPath: ':memory:',
    now: () => fixedNow,
    allowClientOccurredAt: true,
    allowOccurredAtSkew: true,
  });
  try {
    const oldClaim = '2025-01-01T00:00:00.000Z';
    const res = optOut.appendEvent(makeEventReq({ event_id: 'evt_skew_opt', occurred_at: oldClaim }));
    assert.equal(res.event.occurred_at, oldClaim);
    assert.equal(res.event.payload.occurred_at_claimed, undefined);
  } finally {
    optOut.close();
  }
});

test('H-09(b): startup verifies event chain and recorder-roots.jsonl against DB batches', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-rec-roots-'));
  const dbPath = path.join(tmpDir, 'recorder.db');
  const rootsFilePath = path.join(tmpDir, 'recorder-roots.jsonl');

  const rec = createRecorder({
    dbPath,
    rootsFilePath,
    otsMode: 'mock_calendar',
    allowMockOts: true,
  });
  rec.appendEvent(makeEventReq({ event_id: 'evt_roots_0001' }));
  const batch = await rec.runBatch();
  const pubKey = rec.recorderPubKey;
  rec.close();

  // Verify recorder-roots.jsonl was written
  const lines = fs.readFileSync(rootsFilePath, 'utf8').trim().split('\n');
  assert.equal(lines.length, 1);
  const rootEntry = JSON.parse(lines[0]);
  assert.equal(rootEntry.batch_id, batch.batch_id);
  assert.equal(rootEntry.merkle_root, batch.merkle_root);
  assert.equal(rootEntry.recorder_pub_key, pubKey);

  // Clean restart succeeds
  const rec2 = createRecorder({ dbPath, rootsFilePath });
  rec2.close();

  // Replace DB with empty DB while rootsFilePath still exists -> CHAIN_INTEGRITY_ERROR
  fs.unlinkSync(dbPath);
  assert.throws(
    () => createRecorder({ dbPath, rootsFilePath }),
    (err) => err instanceof RecorderError && err.errorCode === 'CHAIN_INTEGRITY_ERROR'
  );

  // Tamper rootsFilePath recorder_pub_key -> CHAIN_INTEGRITY_ERROR
  const tmpDir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-rec-roots2-'));
  const db2Path = path.join(tmpDir2, 'recorder2.db');
  const rec3 = createRecorder({ dbPath: db2Path, otsMode: 'mock_calendar', allowMockOts: true });
  rec3.appendEvent(makeEventReq({ event_id: 'evt_roots_0002' }));
  await rec3.runBatch();
  rec3.close();

  const roots2Path = path.join(tmpDir2, 'recorder-roots.jsonl');
  const badEntry = JSON.parse(fs.readFileSync(roots2Path, 'utf8').trim());
  badEntry.recorder_pub_key = 'f'.repeat(64);
  fs.writeFileSync(roots2Path, `${JSON.stringify(badEntry)}\n`);
  assert.throws(
    () => createRecorder({ dbPath: db2Path, rootsFilePath: roots2Path }),
    (err) => err instanceof RecorderError && err.errorCode === 'CHAIN_INTEGRITY_ERROR'
  );

  // Tamper DB events (bypass trigger by dropping trigger in raw DB) -> startup verifyEventChain fails
  const { DatabaseSync } = require('node:sqlite');
  const db3Path = path.join(tmpDir2, 'recorder3.db');
  const rec4 = createRecorder({ dbPath: db3Path, rootsFilePath: null });
  rec4.appendEvent(makeEventReq({ event_id: 'evt_tamper_0001' }));
  rec4.close();

  const rawDb = new DatabaseSync(db3Path);
  rawDb.exec('DROP TRIGGER prevent_events_update');
  rawDb.exec("UPDATE events SET payload_json = '{\"to_state\":\"HACKED\"}' WHERE event_id = 'evt_tamper_0001'");
  rawDb.close();

  assert.throws(
    () => createRecorder({ dbPath: db3Path, rootsFilePath: null }),
    (err) => err instanceof RecorderError && err.errorCode === 'CHAIN_INTEGRITY_ERROR'
  );

  fs.rmSync(tmpDir, { recursive: true, force: true });
  fs.rmSync(tmpDir2, { recursive: true, force: true });
});

test('Workstream (a): openRecorderDatabase migrates pre-existing receipts table with alg_id columns while keeping append-only triggers intact', () => {
  const { DatabaseSync } = require('node:sqlite');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-rec-mig-'));
  const dbPath = path.join(tmpDir, 'legacy-recorder.db');
  const seed = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  const kp = keyPairFromSeed(seed);
  const issuedAt = '2026-12-09T12:00:00.000Z';

  try {
    // Create a legacy DB lacking party_a_alg_id and party_b_alg_id columns, with append-only triggers and 1 row
    const legacyDb = new DatabaseSync(dbPath);
    legacyDb.exec(`
      CREATE TABLE events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        schema_version TEXT NOT NULL DEFAULT '1.0.0',
        event_id TEXT NOT NULL UNIQUE,
        commitment_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        party_a_id TEXT NOT NULL,
        party_b_id TEXT NOT NULL,
        party_a_pub_key TEXT NOT NULL,
        party_b_pub_key TEXT NOT NULL,
        rule_version TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        occurred_at TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL
      );
      CREATE TABLE receipts (
        event_id TEXT PRIMARY KEY REFERENCES events(event_id),
        schema_version TEXT NOT NULL DEFAULT '1.0.0',
        seq INTEGER NOT NULL UNIQUE,
        commitment_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        event_hash TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        recorder_pub_key TEXT NOT NULL,
        party_a_receipt_id TEXT NOT NULL UNIQUE,
        party_a_id TEXT NOT NULL,
        party_a_payload_hash TEXT NOT NULL,
        party_a_signature TEXT NOT NULL,
        party_b_receipt_id TEXT NOT NULL UNIQUE,
        party_b_id TEXT NOT NULL,
        party_b_payload_hash TEXT NOT NULL,
        party_b_signature TEXT NOT NULL
      );
      CREATE TRIGGER prevent_receipts_update
      BEFORE UPDATE ON receipts
      BEGIN
        SELECT RAISE(ABORT, 'FAIR Recorder: receipts table is append-only; UPDATE is forbidden');
      END;
      CREATE TRIGGER prevent_receipts_delete
      BEFORE DELETE ON receipts
      BEGIN
        SELECT RAISE(ABORT, 'FAIR Recorder: receipts table is append-only; DELETE is forbidden');
      END;
    `);

    const legacyEvent = {
      schema_version: '1.0.0',
      event_id: 'evt_legacy_0001',
      seq: 1,
      commitment_id: 'cmt_legacy_0001',
      event_type: 'COMMITMENT_CREATED',
      actor_id: 'simdev_party_a_0001',
      party_a_id: 'simdev_party_a_0001',
      party_b_id: 'simdev_party_b_0002',
      rule_version: 'sha256:d7e697f22e1a8b2a83a68474d6f862fbf12369717c3bbccd2a5ef3212d6cb64b',
      payload: { from_state: null, to_state: 'CREATED' },
      occurred_at: issuedAt,
      prev_hash: GENESIS_PREV_HASH,
    };
    legacyEvent.event_hash = computeEventHash(legacyEvent);

    const rcptA = signPartyReceipt({
      privateKey: kp.privateKey,
      commitment_id: legacyEvent.commitment_id,
      event_hash: legacyEvent.event_hash,
      event_id: legacyEvent.event_id,
      event_type: legacyEvent.event_type,
      issued_at: issuedAt,
      party_id: legacyEvent.party_a_id,
      receipt_id: 'rcpt_00000001_a',
      role: 'party_a',
      seq: 1,
    });
    const rcptB = signPartyReceipt({
      privateKey: kp.privateKey,
      commitment_id: legacyEvent.commitment_id,
      event_hash: legacyEvent.event_hash,
      event_id: legacyEvent.event_id,
      event_type: legacyEvent.event_type,
      issued_at: issuedAt,
      party_id: legacyEvent.party_b_id,
      receipt_id: 'rcpt_00000001_b',
      role: 'party_b',
      seq: 1,
    });

    legacyDb
      .prepare(
        `INSERT INTO events (seq, schema_version, event_id, commitment_id, event_type, actor_id, party_a_id, party_b_id, party_a_pub_key, party_b_pub_key, rule_version, payload_json, occurred_at, prev_hash, event_hash, created_at)
         VALUES (?, '1.0.0', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        1,
        legacyEvent.event_id,
        legacyEvent.commitment_id,
        legacyEvent.event_type,
        legacyEvent.actor_id,
        legacyEvent.party_a_id,
        legacyEvent.party_b_id,
        'a'.repeat(64),
        'b'.repeat(64),
        legacyEvent.rule_version,
        JSON.stringify(legacyEvent.payload),
        legacyEvent.occurred_at,
        legacyEvent.prev_hash,
        legacyEvent.event_hash,
        issuedAt
      );

    legacyDb
      .prepare(
        `INSERT INTO receipts (event_id, schema_version, seq, commitment_id, event_type, event_hash, issued_at, recorder_pub_key, party_a_receipt_id, party_a_id, party_a_payload_hash, party_a_signature, party_b_receipt_id, party_b_id, party_b_payload_hash, party_b_signature)
         VALUES (?, '1.0.0', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        legacyEvent.event_id,
        1,
        legacyEvent.commitment_id,
        legacyEvent.event_type,
        legacyEvent.event_hash,
        issuedAt,
        kp.publicKeyHex,
        rcptA.receipt_id,
        rcptA.party_id,
        rcptA.payload_hash,
        rcptA.signature,
        rcptB.receipt_id,
        rcptB.party_id,
        rcptB.payload_hash,
        rcptB.signature
      );
    legacyDb.close();

    // Open with createRecorder -> idempotent PRAGMA table_info migration runs without firing triggers
    const rec = createRecorder({ dbPath, keySeed: seed, allowOccurredAtSkew: true });
    try {
      const cols = new Set(rec._db.prepare('PRAGMA table_info(receipts)').all().map((c) => c.name));
      assert.equal(cols.has('party_a_alg_id'), true);
      assert.equal(cols.has('party_b_alg_id'), true);

      const migratedBundle = rec.getReceipts('evt_legacy_0001');
      assert.equal(migratedBundle.party_a_receipt.alg_id, 'ed25519');
      assert.equal(migratedBundle.party_b_receipt.alg_id, 'ed25519');
      assert.equal(verifyReceiptBundle(migratedBundle).valid, true);

      // New event after migration also persists alg_id cleanly
      const next = rec.appendEvent(makeEventReq({ event_id: 'evt_post_mig_0002' }));
      assert.equal(next.receipts.party_a_receipt.alg_id, 'ed25519');
      assert.equal(next.receipts.party_b_receipt.alg_id, 'ed25519');
      assert.deepEqual(rec.getReceipts('evt_post_mig_0002'), next.receipts);

      // Append-only triggers remain intact after migration
      assert.throws(
        () => rec._db.prepare("UPDATE receipts SET party_a_alg_id = 'rsa2048' WHERE event_id = ?").run('evt_legacy_0001'),
        /append-only/
      );
      assert.throws(
        () => rec._db.prepare('DELETE FROM receipts WHERE event_id = ?').run('evt_legacy_0001'),
        /append-only/
      );
    } finally {
      rec.close();
    }

    // Re-opening a second time is idempotent
    const recAgain = createRecorder({ dbPath, keySeed: seed });
    recAgain.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
