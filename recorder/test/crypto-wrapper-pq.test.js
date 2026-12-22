'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const {
  BATCH_ROOT_DOMAIN_TAG,
  RecorderError,
  computeBatchRootSignPayload,
  createRecorder,
  cryptoWrapper,
  keyPairFromSeed,
  verifyBatchSummarySignature,
  verifyReceiptBundle,
} = require('../src');
const { createCryptoWrapper } = require('../src/crypto-wrapper');
const { openRecorderDatabase, rowToBatchSummary } = require('../src/store');
const { createApp } = require('../../backend/src/app');
const { LiveRecorderClient } = require('../../backend/src/recorder-adapter/live-recorder-client');
const { MockRecorderClient } = require('../../backend/src/recorder-adapter/mock-recorder-client');

const CLI_PATH = path.resolve(__dirname, '../src/cli.js');

function makeEventReq(seqTag, overrides = {}) {
  return {
    event_id: `evt_pq_${seqTag}`,
    commitment_id: 'cmt_pq_test_0001',
    event_type: 'COMMITMENT_CREATED',
    actor_id: 'simdev_party_a_0001',
    party_a_id: 'simdev_party_a_0001',
    party_b_id: 'simdev_party_b_0002',
    party_a_pub_key: 'a'.repeat(64),
    party_b_pub_key: 'b'.repeat(64),
    rule_version: 'sha256:0c24818c31081156bc598dd3fa0fbeedd317be34002de36dd561df788e76874e',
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

test('crypto-wrapper: algorithm registry, keygen, deterministic seeds, and key import/export roundtrip', () => {
  const algs = cryptoWrapper.listAlgorithms().map((a) => a.alg_id).sort();
  assert.deepEqual(algs, ['ed25519', 'hybrid:ed25519+ml-dsa-65', 'ml-dsa-65', 'ml-kem-768']);

  for (const algId of algs) {
    const spec = cryptoWrapper.getAlgorithmSpec(algId);
    assert.equal(spec.alg_id, algId);
    assert.equal(typeof spec.crypto_version, 'string');
  }
  assert.throws(() => cryptoWrapper.getAlgorithmSpec('rsa-2048'), /Unsupported crypto algorithm/);

  // Ed25519 deterministic seed + export/import
  const edSeed = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  const ed1 = cryptoWrapper.keyPairFromSeed('ed25519', edSeed);
  const ed2 = cryptoWrapper.keyPairFromSeed('ed25519', Buffer.from(edSeed, 'hex'));
  assert.equal(ed1.publicKeyEncoded, ed2.publicKeyEncoded);
  assert.match(ed1.publicKeyEncoded, /^[0-9a-f]{64}$/);
  const edReimported = cryptoWrapper.importPublicKey('ed25519', ed1.publicKeyEncoded);
  assert.equal(cryptoWrapper.exportPublicKey('ed25519', edReimported), ed1.publicKeyEncoded);

  // ML-DSA-65 random + deterministic seed + export/import + sign/verify
  const mlRandom = cryptoWrapper.generateKeyPair('ml-dsa-65');
  assert.equal(mlRandom.alg_id, 'ml-dsa-65');
  const mlMsg = Buffer.from('FAIR-MLDSA-TEST-MSG', 'utf8');
  const mlSig = cryptoWrapper.sign('ml-dsa-65', mlMsg, mlRandom.privateKey);
  assert.equal(cryptoWrapper.verify('ml-dsa-65', mlMsg, mlRandom.publicKey, mlSig), true);
  assert.equal(cryptoWrapper.verify('ml-dsa-65', mlMsg, mlRandom.publicKeyEncoded, mlSig.toString('base64')), true);
  assert.equal(cryptoWrapper.verify('ml-dsa-65', Buffer.from('tampered'), mlRandom.publicKey, mlSig), false);

  const mlSeed1 = cryptoWrapper.keyPairFromSeed('ml-dsa-65', edSeed);
  const mlSeed2 = cryptoWrapper.keyPairFromSeed('ml-dsa-65', edSeed);
  assert.equal(mlSeed1.publicKeyEncoded, mlSeed2.publicKeyEncoded);
  const mlReimported = cryptoWrapper.importPublicKey('ml-dsa-65', mlSeed1.publicKeyEncoded);
  assert.equal(cryptoWrapper.exportPublicKey('ml-dsa-65', mlReimported), mlSeed1.publicKeyEncoded);
});

test('crypto-wrapper: ML-KEM-768 encapsulate/decapsulate roundtrip and tamper detection', () => {
  const kemKp = cryptoWrapper.generateKeyPair('ml-kem-768');
  assert.equal(kemKp.alg_id, 'ml-kem-768');
  const exported = cryptoWrapper.exportPublicKey('ml-kem-768', kemKp.publicKey);
  const imported = cryptoWrapper.importPublicKey('ml-kem-768', exported);

  const { alg_id, ciphertext, sharedSecret } = cryptoWrapper.encapsulate('ml-kem-768', imported);
  assert.equal(alg_id, 'ml-kem-768');
  assert.equal(Buffer.isBuffer(ciphertext), true);
  assert.equal(Buffer.isBuffer(sharedSecret), true);
  assert.equal(sharedSecret.length, 32);

  const decapsulated = cryptoWrapper.decapsulate('ml-kem-768', ciphertext, kemKp.privateKey);
  assert.equal(Buffer.compare(sharedSecret, decapsulated), 0);

  // Wrong key decapsulation yields different shared secret (implicit rejection in ML-KEM)
  const otherKp = cryptoWrapper.generateKeyPair('ml-kem-768');
  const wrongSecret = cryptoWrapper.decapsulate('ml-kem-768', ciphertext, otherKp.privateKey);
  assert.notEqual(Buffer.compare(sharedSecret, wrongSecret), 0);

  // Non-KEM algorithm rejected for encapsulate/decapsulate
  assert.throws(() => cryptoWrapper.encapsulate('ed25519', kemKp.publicKey), /does not support key encapsulation/);
  assert.throws(() => cryptoWrapper.sign('ml-kem-768', Buffer.from('x'), kemKp.privateKey), /does not support single-key signing/);
});

test('crypto-wrapper: hybrid Ed25519 + ML-DSA-65 batch root signing detects tampering on EITHER half', () => {
  const edKp = cryptoWrapper.generateKeyPair('ed25519');
  const mlKp = cryptoWrapper.generateKeyPair('ml-dsa-65');

  const payload = computeBatchRootSignPayload({
    batch_id: 'batch_20261210_000000Z_0001',
    merkle_root: `sha256:${'a'.repeat(64)}`,
    start_seq: 1,
    end_seq: 5,
    event_count: 5,
    created_at: '2026-12-10T00:00:00.000Z',
  });
  assert.equal(payload.toString('utf8').startsWith(BATCH_ROOT_DOMAIN_TAG), true);

  const hybridSig = cryptoWrapper.signHybridBatchRoot({
    ed25519PrivateKey: edKp.privateKey,
    mldsaPrivateKey: mlKp.privateKey,
    batchPayload: payload,
  });
  assert.equal(hybridSig.alg_id, 'hybrid:ed25519+ml-dsa-65');
  assert.match(hybridSig.ed25519_sig, /^[0-9a-f]{128}$/);
  assert.equal(typeof hybridSig.mldsa_sig, 'string');

  const validRes = cryptoWrapper.verifyHybridBatchRoot({
    ed25519PublicKey: edKp.publicKeyEncoded,
    mldsaPublicKey: mlKp.publicKeyEncoded,
    batchPayload: payload,
    rootSignature: hybridSig,
  });
  assert.equal(validRes.valid, true);
  assert.equal(validRes.ed25519_valid, true);
  assert.equal(validRes.mldsa_valid, true);

  // 1) Tamper ONLY Ed25519 signature half -> fails
  const badEd = { ...hybridSig, ed25519_sig: '0'.repeat(128) };
  const badEdRes = cryptoWrapper.verifyHybridBatchRoot({
    ed25519PublicKey: edKp.publicKeyEncoded,
    mldsaPublicKey: mlKp.publicKeyEncoded,
    batchPayload: payload,
    rootSignature: badEd,
  });
  assert.equal(badEdRes.valid, false);
  assert.equal(badEdRes.ed25519_valid, false);
  assert.equal(badEdRes.mldsa_valid, true);

  // 2) Tamper ONLY ML-DSA signature half -> fails
  const mlBytes = Buffer.from(hybridSig.mldsa_sig, 'base64');
  mlBytes[0] ^= 0xff;
  const badMl = { ...hybridSig, mldsa_sig: mlBytes.toString('base64') };
  const badMlRes = cryptoWrapper.verifyHybridBatchRoot({
    ed25519PublicKey: edKp.publicKeyEncoded,
    mldsaPublicKey: mlKp.publicKeyEncoded,
    batchPayload: payload,
    rootSignature: badMl,
  });
  assert.equal(badMlRes.valid, false);
  assert.equal(badMlRes.ed25519_valid, true);
  assert.equal(badMlRes.mldsa_valid, false);

  // 3) Tamper payload -> both halves fail
  const tamperedPayload = Buffer.from(payload.toString('utf8').replace('"event_count":5', '"event_count":6'), 'utf8');
  const badPayloadRes = cryptoWrapper.verifyHybridBatchRoot({
    ed25519PublicKey: edKp.publicKeyEncoded,
    mldsaPublicKey: mlKp.publicKeyEncoded,
    batchPayload: tamperedPayload,
    rootSignature: hybridSig,
  });
  assert.equal(badPayloadRes.valid, false);
  assert.equal(badPayloadRes.ed25519_valid, false);
  assert.equal(badPayloadRes.mldsa_valid, false);
});

test('crypto-wrapper: provider swap interface (constructor injection and setCryptoProvider)', () => {
  let signCalls = 0;
  let verifyCalls = 0;
  let encapCalls = 0;

  const mockProvider = {
    name: 'mock-liboqs-provider',
    generateKeyPair(algId) {
      return {
        privateKey: { mockAlg: algId, secret: `priv-${algId}` },
        publicKey: { mockAlg: algId, pub: `pub-${algId}` },
      };
    },
    exportPublicKey(algId, pubKey) {
      if (algId === 'ed25519') return '1'.repeat(64);
      return Buffer.from(pubKey.pub, 'utf8').toString('base64');
    },
    importPublicKey(algId, encoded) {
      return { mockAlg: algId, encoded };
    },
    sign(algId, msgBuf, privKey) {
      signCalls += 1;
      return Buffer.from(`sig:${algId}:${privKey.secret}:${msgBuf.toString('hex')}`, 'utf8');
    },
    verify(algId, msgBuf, _pubKey, sigBuf) {
      verifyCalls += 1;
      const expectedPrefix = `sig:${algId}:priv-${algId}:${msgBuf.toString('hex')}`;
      return sigBuf.toString('utf8') === expectedPrefix;
    },
    encapsulate(algId) {
      encapCalls += 1;
      return {
        ciphertext: Buffer.from(`ct-${algId}`),
        sharedSecret: Buffer.alloc(32, 0xaa),
      };
    },
    decapsulate() {
      return Buffer.alloc(32, 0xaa);
    },
  };

  // Constructor injection
  const injected = createCryptoWrapper({ provider: mockProvider });
  assert.equal(injected.getCryptoProvider().name, 'mock-liboqs-provider');
  const edKp = injected.generateKeyPair('ed25519');
  const mlKp = injected.generateKeyPair('ml-dsa-65');
  const kemKp = injected.generateKeyPair('ml-kem-768');

  const sig = injected.sign('ml-dsa-65', Buffer.from('abc'), mlKp.privateKey);
  assert.equal(injected.verify('ml-dsa-65', Buffer.from('abc'), mlKp.publicKey, sig), true);
  const kem = injected.encapsulate('ml-kem-768', kemKp.publicKey);
  assert.equal(Buffer.compare(kem.sharedSecret, injected.decapsulate('ml-kem-768', kem.ciphertext, kemKp.privateKey)), 0);
  assert.equal(signCalls, 1);
  assert.equal(verifyCalls, 1);
  assert.equal(encapCalls, 1);

  // Runtime setCryptoProvider + resetCryptoProvider on an isolated wrapper
  const swappable = createCryptoWrapper();
  assert.equal(swappable.getCryptoProvider().name, 'node:crypto');
  assert.throws(() => swappable.setCryptoProvider({}), /missing required method/);
  swappable.setCryptoProvider(mockProvider);
  assert.equal(swappable.getCryptoProvider().name, 'mock-liboqs-provider');
  const hybrid = swappable.signHybridBatchRoot({
    ed25519PrivateKey: edKp.privateKey,
    mldsaPrivateKey: mlKp.privateKey,
    batchPayload: Buffer.from('payload'),
  });
  const hybridVerify = swappable.verifyHybridBatchRoot({
    ed25519PublicKey: edKp.publicKeyEncoded,
    mldsaPublicKey: mlKp.publicKeyEncoded,
    batchPayload: Buffer.from('payload'),
    rootSignature: hybrid,
  });
  assert.equal(hybridVerify.valid, true);
  swappable.resetCryptoProvider();
  assert.equal(swappable.getCryptoProvider().name, 'node:crypto');
});

test('Recorder PQ persistence, dual-signed runBatch, verifyBatchSummarySignature, verify-batch CLI, and reanchorBatchHistory', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-rec-pq-'));
  const dbPath = path.join(tmpDir, 'recorder.db');
  const otsDir = path.join(tmpDir, 'ots');
  const rootsFilePath = path.join(tmpDir, 'recorder-roots.jsonl');

  try {
    const rec = createRecorder({
      dbPath,
      otsDir,
      rootsFilePath,
      otsMode: 'mock_calendar',
      allowMockOts: true,
    });
    const pqKeyPath = path.join(tmpDir, 'recorder-pq-key.json');
    assert.equal(fs.existsSync(pqKeyPath), true);
    assert.equal(fs.statSync(pqKeyPath).mode & 0o777, 0o600);
    const initialPqPub = rec.recorderPqPubKey;
    const initialEdPub = rec.recorderPubKey;

    rec.appendEvent(makeEventReq('0001'));
    rec.appendEvent(makeEventReq('0002'));
    const batch1 = await rec.runBatch();
    assert.equal(batch1.status, 'batched');
    assert.ok(batch1.root_signature);
    assert.equal(batch1.root_signature.alg_id, 'hybrid:ed25519+ml-dsa-65');
    assert.equal(batch1.root_signature.recorder_mldsa_pub_key_b64, initialPqPub);
    assert.deepEqual(rec.getBatch(batch1.batch_id), batch1);

    // ReceiptProofBundle remains untouched (no root_signature leaked onto bundle)
    const bundle1 = rec.getReceipts('evt_pq_0001');
    assert.equal(bundle1.root_signature, undefined);
    assert.equal(verifyReceiptBundle(bundle1, { requireBatched: true }).valid, true);

    // Verify BatchSummary signature + tamper detection
    const okVerify = verifyBatchSummarySignature(batch1, {
      expectedEd25519PubKey: initialEdPub,
      expectedMldsaPubKey: initialPqPub,
    });
    assert.equal(okVerify.valid, true);
    assert.equal(okVerify.ed25519_valid, true);
    assert.equal(okVerify.mldsa_valid, true);

    const tamperedBatch = structuredClone(batch1);
    tamperedBatch.event_count = 999;
    const badVerify = verifyBatchSummarySignature(tamperedBatch, {
      expectedEd25519PubKey: initialEdPub,
      expectedMldsaPubKey: initialPqPub,
    });
    assert.equal(badVerify.valid, false);
    assert.equal(badVerify.ed25519_valid, false);
    assert.equal(badVerify.mldsa_valid, false);

    // Reopen recorder -> reloads identical PQ keypair and verifies roots log on startup
    rec.close();
    const rec2 = createRecorder({
      dbPath,
      otsDir,
      rootsFilePath,
      otsMode: 'mock_calendar',
      allowMockOts: true,
    });
    assert.equal(rec2.recorderPqPubKey, initialPqPub);
    assert.equal(rec2.recorderPubKey, initialEdPub);

    // Re-anchor historical batches via reanchorBatchHistory()
    const reanchorRes = await rec2.reanchorBatchHistory();
    assert.equal(reanchorRes.reanchored_count, 1);
    const reanchored = reanchorRes.batches[0];
    assert.equal(reanchored.status, 'reanchored');
    assert.equal(reanchored.reanchor_parent_batch_id, batch1.batch_id);
    assert.equal(reanchored.merkle_root, batch1.merkle_root);
    assert.equal(fs.existsSync(path.join(otsDir, `${reanchored.batch_id}.ots`)), true);
    assert.deepEqual(rec2.getBatch(reanchored.batch_id), reanchored);

    const reanchorVerify = verifyBatchSummarySignature(reanchored, {
      expectedEd25519PubKey: initialEdPub,
      expectedMldsaPubKey: initialPqPub,
    });
    assert.equal(reanchorVerify.valid, true);

    // Verify reanchorBatchHistory is non-intrusive to subsequent runBatch()
    rec2.appendEvent(makeEventReq('0003'));
    const batch2 = await rec2.runBatch();
    assert.equal(batch2.status, 'batched');
    assert.equal(batch2.start_seq, 3);
    assert.equal(batch2.end_seq, 3);
    assert.equal(batch2.event_count, 1);
    rec2.close();

    // CLI verify-batch (--db --batch-id and file mode)
    const cliDbOut = JSON.parse(
      execFileSync(
        process.execPath,
        [CLI_PATH, 'verify-batch', '--db', dbPath, '--batch-id', batch1.batch_id],
        { encoding: 'utf8' }
      )
    );
    assert.equal(cliDbOut.valid, true);
    assert.equal(cliDbOut.ed25519_valid, true);
    assert.equal(cliDbOut.mldsa_valid, true);

    const batchJsonPath = path.join(tmpDir, 'batch1.json');
    fs.writeFileSync(batchJsonPath, JSON.stringify(batch1, null, 2));
    const cliFileOut = JSON.parse(
      execFileSync(
        process.execPath,
        [CLI_PATH, 'verify-batch', batchJsonPath, '--ed25519-pub-key', initialEdPub, '--mldsa-pub-key', initialPqPub],
        { encoding: 'utf8' }
      )
    );
    assert.equal(cliFileOut.valid, true);

    // Tamper root_signature in recorder-roots.jsonl -> startup check fails with CHAIN_INTEGRITY_ERROR
    const lines = fs.readFileSync(rootsFilePath, 'utf8').trim().split('\n');
    assert.equal(lines.length, 3);
    const firstEntry = JSON.parse(lines[0]);
    firstEntry.root_signature.ed25519_sig = 'f'.repeat(128);
    lines[0] = JSON.stringify(firstEntry);
    fs.writeFileSync(rootsFilePath, lines.join('\n') + '\n');

    assert.throws(
      () => createRecorder({ dbPath, otsDir, rootsFilePath }),
      (err) => err instanceof RecorderError && err.errorCode === 'CHAIN_INTEGRITY_ERROR'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('SQLite migration adds PQ batch columns on legacy DBs and startup skips PQ check for legacy roots JSONL', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-rec-batch-mig-'));
  const dbPath = path.join(tmpDir, 'legacy.db');
  const rootsFilePath = path.join(tmpDir, 'recorder-roots.jsonl');
  const seed = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  const kp = keyPairFromSeed(seed);

  try {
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
      CREATE TABLE batches (
        batch_id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        event_count INTEGER NOT NULL,
        start_seq INTEGER,
        end_seq INTEGER,
        merkle_root TEXT,
        ots_mode TEXT,
        ots_status TEXT,
        ots_calendar_url TEXT,
        ots_proof_base64 TEXT,
        bitcoin_block_height INTEGER,
        ots_anchored_at TEXT,
        ots_file_path TEXT,
        created_at TEXT NOT NULL
      );
      CREATE TRIGGER prevent_batches_update BEFORE UPDATE ON batches
      BEGIN
        SELECT RAISE(ABORT, 'immutable');
      END;
    `);
    const legacyRoot = `sha256:${'c'.repeat(64)}`;
    legacyDb.prepare(`
      INSERT INTO batches (batch_id, status, event_count, start_seq, end_seq, merkle_root, ots_mode, ots_status, ots_calendar_url, ots_proof_base64, bitcoin_block_height, ots_anchored_at, ots_file_path, created_at)
      VALUES ('batch_legacy_0001', 'batched', 1, 1, 1, ?, 'mock_calendar', 'mock_anchored', 'mock://local', 'AAAA', NULL, '2026-12-09T00:00:00Z', NULL, '2026-12-09T00:00:00Z')
    `).run(legacyRoot);
    legacyDb.close();

    // Legacy recorder-roots.jsonl line lacking root_signature
    fs.writeFileSync(
      rootsFilePath,
      JSON.stringify({
        batch_id: 'batch_legacy_0001',
        merkle_root: legacyRoot,
        start_seq: 1,
        end_seq: 1,
        event_count: 1,
        recorder_pub_key: kp.publicKeyHex,
        created_at: '2026-12-09T00:00:00Z',
      }) + '\n'
    );

    const migratedDb = openRecorderDatabase(dbPath);
    const cols = new Set(migratedDb.prepare('PRAGMA table_info(batches)').all().map((c) => c.name));
    assert.equal(cols.has('root_alg_id'), true);
    assert.equal(cols.has('root_ed25519_sig'), true);
    assert.equal(cols.has('root_mldsa_sig'), true);
    assert.equal(cols.has('recorder_mldsa_pub_key_b64'), true);
    assert.equal(cols.has('reanchor_parent_batch_id'), true);
    const legacyRow = migratedDb.prepare('SELECT * FROM batches WHERE batch_id = ?').get('batch_legacy_0001');
    assert.equal(rowToBatchSummary(legacyRow).root_signature, null);
    migratedDb.close();

    // Startup succeeds when legacy roots line omits root_signature
    const rec = createRecorder({ dbPath, keySeed: seed, rootsFilePath });
    const legacySummary = rec.getBatch('batch_legacy_0001');
    assert.equal(legacySummary.root_signature, null);
    rec.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Backend LiveRecorderClient, MockRecorderClient, and HTTP discovery parity for PQ keys and dual-signed batches', async () => {
  const mock = new MockRecorderClient({ allowOccurredAtSkew: true });
  const live = new LiveRecorderClient({ dbPath: ':memory:', otsMode: 'mock_calendar', allowMockOts: true, allowOccurredAtSkew: true });

  try {
    assert.equal(typeof mock.getRecorderPqPubKey(), 'string');
    assert.equal(typeof live.getRecorderPqPubKey(), 'string');
    assert.ok(mock.getRecorderPqPubKey().length > 1000);
    assert.ok(live.getRecorderPqPubKey().length > 1000);

    const req = makeEventReq('0099');
    mock.appendEvent(req);
    live.appendEvent(req);

    const mockBatch = mock.runBatch({ mode: 'mock_calendar' });
    const liveBatch = await live.runBatch({ mode: 'mock_calendar' });

    assert.equal(
      verifyBatchSummarySignature(mockBatch, {
        expectedEd25519PubKey: mock.getRecorderPubKey(),
        expectedMldsaPubKey: mock.getRecorderPqPubKey(),
      }).valid,
      true
    );
    assert.equal(
      verifyBatchSummarySignature(liveBatch, {
        expectedEd25519PubKey: live.getRecorderPubKey(),
        expectedMldsaPubKey: live.getRecorderPqPubKey(),
      }).valid,
      true
    );
  } finally {
    live.close();
  }

  // HTTP discovery endpoints expose pq_pub_key and pq_algorithm while preserving Ed25519 fields
  const app = createApp({ dbPath: ':memory:', useMockRecorder: true });
  const server = http.createServer(app.handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;

  try {
    for (const p of ['/api/v1/recorder/pubkey', '/.well-known/fair-recorder.json']) {
      const res = await fetch(`http://127.0.0.1:${port}${p}`);
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.match(body.recorder_pub_key, /^[0-9a-f]{64}$/);
      assert.equal(body.algorithm, 'Ed25519');
      assert.equal(body.alg_id, 'ed25519');
      assert.equal(body.pq_pub_key, app.recorderClient.getRecorderPqPubKey());
      assert.equal(body.pq_algorithm, 'ML-DSA-65');
      assert.equal(body.pq_alg_id, 'ml-dsa-65');
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    app.close();
  }
});
