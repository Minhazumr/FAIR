'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const {
  createRecorder,
  buildMerkleTree,
  verifyMerkleProof,
  verifyReceiptBundle,
  verifyOtsBinary,
  frameOtsProof,
  parseOtsProof,
  upgradeOtsProof,
  createOtsClient,
  httpCalendarTransport,
  sha256Prefixed,
  OTS_MAGIC_HEADER,
  RecorderError,
} = require('../src');

function makeReq(idx) {
  return {
    event_id: `evt_batch_${String(idx).padStart(4, '0')}`,
    commitment_id: 'cmt_batch_0001',
    event_type: idx === 1 ? 'COMMITMENT_CREATED' : 'PROXIMITY_VERIFIED',
    actor_id: 'simdev_party_a_0001',
    party_a_id: 'simdev_party_a_0001',
    party_b_id: 'simdev_party_b_0002',
    party_a_pub_key: 'a'.repeat(64),
    party_b_pub_key: 'b'.repeat(64),
    rule_version: 'sha256:d7e697f22e1a8b2a83a68474d6f862fbf12369717c3bbccd2a5ef3212d6cb64b',
    payload: {
      from_state: idx === 1 ? null : 'ANCHOR_DROPPED',
      to_state: idx === 1 ? 'CREATED' : 'PROXIMITY_VERIFIED',
      vertical: 'equipment_loan',
    },
    occurred_at: new Date().toISOString(),
  };
}

test('Merkle tree builds and verifies inclusion proofs for tree sizes 1, 2, 3, and 5', () => {
  for (const size of [1, 2, 3, 5]) {
    const hashes = Array.from({ length: size }, (_, i) => sha256Prefixed(`event-${size}-${i}`));
    const tree = buildMerkleTree(hashes, `batch_test_${size}`);
    assert.equal(tree.tree_size, size);
    assert.equal(tree.proofs.length, size);

    if (size === 1) {
      assert.equal(tree.merkle_root, tree.leaves[0]);
      assert.deepEqual(tree.proofs[0].siblings, []);
    }

    for (let i = 0; i < size; i += 1) {
      const proof = tree.proofs[i];
      const v = verifyMerkleProof(proof, hashes[i]);
      assert.equal(v.valid, true, `size=${size}, idx=${i}: ${v.reason}`);

      // Tamper root
      const badRoot = { ...proof, merkle_root: sha256Prefixed('wrong') };
      assert.equal(verifyMerkleProof(badRoot, hashes[i]).valid, false);

      // Tamper event hash
      assert.equal(verifyMerkleProof(proof, sha256Prefixed('other-event')).valid, false);

      // Tamper sibling direction if siblings exist
      if (proof.siblings.length > 0) {
        const flipped = structuredClone(proof);
        flipped.siblings[0].position = flipped.siblings[0].position === 'left' ? 'right' : 'left';
        assert.equal(verifyMerkleProof(flipped, hashes[i]).valid, false);
      }
    }
  }
});

test('runBatch batches unbatched events, returns empty_noop when idle, and writes valid .ots files', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-rec-batch-'));
  const dbPath = path.join(tmpDir, 'recorder.db');
  const otsDir = path.join(tmpDir, 'ots');
  const recorder = createRecorder({ dbPath, otsDir, otsMode: 'mock_calendar', allowMockOts: true });

  try {
    const noop1 = await recorder.runBatch();
    assert.equal(noop1.status, 'empty_noop');
    assert.equal(noop1.event_count, 0);
    assert.equal(noop1.start_seq, null);
    assert.equal(noop1.end_seq, null);
    assert.equal(noop1.merkle_root, null);
    assert.equal(noop1.ots_anchor, null);

    // Log 3 events -> batch 1
    for (let i = 1; i <= 3; i += 1) {
      recorder.appendEvent(makeReq(i));
    }
    const batch1 = await recorder.runBatch();
    assert.equal(batch1.status, 'batched');
    assert.equal(batch1.event_count, 3);
    assert.equal(batch1.start_seq, 1);
    assert.equal(batch1.end_seq, 3);
    assert.match(batch1.merkle_root, /^sha256:[0-9a-f]{64}$/);
    assert.equal(batch1.ots_anchor.mode, 'mock_calendar');
    assert.equal(batch1.ots_anchor.status, 'mock_anchored');
    assert.equal(batch1.ots_anchor.calendar_url, 'mock://local-ots-calendar');

    // Check .ots file written to otsDir and valid OTS v1 magic header
    const otsFile = path.join(otsDir, `${batch1.batch_id}.ots`);
    assert.equal(fs.existsSync(otsFile), true);
    const otsBytes = fs.readFileSync(otsFile);
    assert.equal(otsBytes.subarray(0, OTS_MAGIC_HEADER.length).equals(OTS_MAGIC_HEADER), true);
    const otsCheck = verifyOtsBinary(otsBytes, { expectedMerkleRoot: batch1.merkle_root });
    assert.equal(otsCheck.valid, true, otsCheck.error);
    assert.equal(otsCheck.parsed.attestations[0].calendar_url, 'mock://local-ots-calendar');

    // Check getReceipts now includes merkle_proof and ots_anchor
    for (let i = 1; i <= 3; i += 1) {
      const bundle = recorder.getReceipts(`evt_batch_${String(i).padStart(4, '0')}`);
      assert.notEqual(bundle.merkle_proof, null);
      assert.notEqual(bundle.ots_anchor, null);
      const v = verifyReceiptBundle(bundle, { requireBatched: true });
      assert.equal(v.valid, true, JSON.stringify(v.errors));
      assert.equal(v.merkle_proof_valid, true);
      assert.equal(v.ots_anchor_valid, true);
    }

    // Immediate second runBatch returns empty_noop
    const noop2 = await recorder.runBatch();
    assert.equal(noop2.status, 'empty_noop');

    // Log 5 more events -> batch 2
    for (let i = 4; i <= 8; i += 1) {
      recorder.appendEvent(makeReq(i));
    }
    const batch2 = await recorder.runBatch();
    assert.equal(batch2.status, 'batched');
    assert.equal(batch2.event_count, 5);
    assert.equal(batch2.start_seq, 4);
    assert.equal(batch2.end_seq, 8);
    assert.deepEqual(recorder.getBatch(batch2.batch_id), batch2);

    const bundle7 = recorder.getReceipts('evt_batch_0007');
    assert.equal(verifyReceiptBundle(bundle7, { requireBatched: true }).valid, true);
  } finally {
    recorder.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('live OTS HTTP transport submits 32-byte digest and produces valid pending .ots proof', async () => {
  // Spin up local HTTP mock of OpenTimestamps calendar /digest endpoint
  let receivedDigest = null;
  const server = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/digest') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        receivedDigest = Buffer.concat(chunks);
        // Valid OTS PendingAttestation ops suffix: 0x00 + 8-byte magic + varbytes(varbytes(uri))
        const uri = Buffer.from('http://127.0.0.1/mock-live-cal', 'utf8');
        const uriField = Buffer.concat([Buffer.from([uri.length]), uri]);
        const att = Buffer.concat([
          Buffer.from([0x00]),
          Buffer.from('83dfe30d2ef90c8e', 'hex'),
          Buffer.from([uriField.length]),
          uriField,
        ]);
        res.writeHead(200, { 'Content-Type': 'application/vnd.opentimestamps.v1' });
        res.end(att);
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const calUrl = `http://127.0.0.1:${addr.port}`;

  const recorder = createRecorder({
    dbPath: ':memory:',
    otsMode: 'live',
    otsCalendarUrl: calUrl,
  });

  try {
    recorder.appendEvent(makeReq(1));
    const batch = await recorder.runBatch({ mode: 'live' });
    assert.equal(batch.status, 'batched');
    assert.equal(batch.ots_anchor.mode, 'live');
    assert.equal(batch.ots_anchor.status, 'pending');
    assert.equal(batch.ots_anchor.calendar_url, calUrl);
    assert.equal(receivedDigest.length, 32);
    assert.equal(`sha256:${receivedDigest.toString('hex')}`, batch.merkle_root);

    const bundle = recorder.getReceipts('evt_batch_0001');
    const v = verifyReceiptBundle(bundle, { requireBatched: true });
    assert.equal(v.valid, true, JSON.stringify(v.errors));
  } finally {
    recorder.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('configurable batch scheduler triggers periodically in test mode', async () => {
  const recorder = createRecorder({
    dbPath: ':memory:',
    batchIntervalSeconds: 0.05,
    otsMode: 'mock_calendar',
    allowMockOts: true,
  });
  const batches = [];
  try {
    recorder.appendEvent(makeReq(1));
    await new Promise((resolve, reject) => {
      recorder.startBatchScheduler({
        intervalSeconds: 0.05,
        mode: 'mock_calendar',
        onBatch: (summary) => {
          batches.push(summary);
          if (summary.status === 'batched') {
            resolve();
          }
        },
        onError: reject,
      });
    });
    recorder.stopBatchScheduler();
    assert.equal(batches.some((b) => b.status === 'batched' && b.event_count === 1), true);
  } finally {
    recorder.close();
  }
});

function encodeVarUintTest(n) {
  const bytes = [];
  let v = n;
  do {
    let b = v & 0x7f;
    v = Math.floor(v / 128);
    if (v > 0) b |= 0x80;
    bytes.push(b);
  } while (v > 0);
  return Buffer.from(bytes);
}

function encodeVarBytesTest(buf) {
  return Buffer.concat([encodeVarUintTest(buf.length), buf]);
}

test('H-05: otsMode defaults to testnet and mock_calendar is gated behind allowMockOts or FAIR_ALLOW_MOCK_OTS', async () => {
  const defaultClient = createOtsClient();
  assert.equal(defaultClient.defaultMode, 'testnet');

  const defaultRec = createRecorder({ dbPath: ':memory:' });
  try {
    assert.equal(defaultRec.getStatus().ots_mode, 'testnet');
    defaultRec.appendEvent(makeReq(1));
    await assert.rejects(
      () => defaultRec.runBatch({ mode: 'mock_calendar' }),
      (err) => err instanceof RecorderError && err.statusCode === 403 && err.errorCode === 'MOCK_OTS_DISABLED'
    );
  } finally {
    defaultRec.close();
  }

  assert.throws(
    () => createRecorder({ dbPath: ':memory:', otsMode: 'mock_calendar' }),
    (err) => err instanceof RecorderError && err.statusCode === 403 && err.errorCode === 'MOCK_OTS_DISABLED'
  );

  // Env var FAIR_ALLOW_MOCK_OTS=true unlocks mock_calendar
  const prevEnv = process.env.FAIR_ALLOW_MOCK_OTS;
  process.env.FAIR_ALLOW_MOCK_OTS = 'true';
  try {
    const rec = createRecorder({ dbPath: ':memory:', otsMode: 'mock_calendar' });
    rec.appendEvent(makeReq(1));
    const batch = await rec.runBatch();
    assert.equal(batch.ots_anchor.status, 'mock_anchored');
    rec.close();
  } finally {
    if (prevEnv === undefined) {
      delete process.env.FAIR_ALLOW_MOCK_OTS;
    } else {
      process.env.FAIR_ALLOW_MOCK_OTS = prevEnv;
    }
  }
});

test('H-05 & H-07: upgradeOtsProof evaluates all OTS ops, enforces calendar allowlist, and recorder.upgradeBatch records immutable upgrade', async () => {
  const prependArg = Buffer.from('aa11', 'hex');
  const appendArg = Buffer.from('bb22', 'hex');
  const forkAppendArg = Buffer.from('cc33', 'hex');
  const expectedBlockHeight = 875432;

  let expectedFork1Commitment = null;
  let expectedFork2Commitment = null;
  let return404 = true;

  const server = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/digest') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const digest = Buffer.concat(chunks);
        // Compute branch 1: prepend -> sha256 -> sha1 -> reverse -> pending
        let m1 = Buffer.concat([prependArg, digest]);
        m1 = crypto.createHash('sha256').update(m1).digest();
        m1 = crypto.createHash('sha1').update(m1).digest();
        m1 = Buffer.from(m1).reverse();
        expectedFork1Commitment = m1.toString('hex');

        // Compute branch 2: append -> ripemd160 -> hexlify -> sha256 -> pending
        let m2 = Buffer.concat([digest, appendArg]);
        m2 = crypto.createHash('ripemd160').update(m2).digest();
        m2 = Buffer.from(m2.toString('hex'), 'ascii');
        m2 = crypto.createHash('sha256').update(m2).digest();
        expectedFork2Commitment = m2.toString('hex');

        const uri = Buffer.from(`http://127.0.0.1:${server.address().port}`, 'utf8');
        const pendingAtt = Buffer.concat([
          Buffer.from([0x00]),
          Buffer.from('83dfe30d2ef90c8e', 'hex'),
          encodeVarBytesTest(encodeVarBytesTest(uri)),
        ]);

        const branch1 = Buffer.concat([
          Buffer.from([0xf0]),
          encodeVarBytesTest(prependArg),
          Buffer.from([0x08, 0x02, 0xf2]),
          pendingAtt,
        ]);
        const branch2 = Buffer.concat([
          Buffer.from([0xf1]),
          encodeVarBytesTest(appendArg),
          Buffer.from([0x03, 0xf3, 0x08]),
          pendingAtt,
        ]);

        const ops = Buffer.concat([Buffer.from([0xff]), branch1, branch2]);
        res.writeHead(200, { 'Content-Type': 'application/vnd.opentimestamps.v1' });
        res.end(ops);
      });
      return;
    }

    if (req.method === 'GET' && req.url.startsWith('/timestamp/')) {
      const hex = req.url.slice('/timestamp/'.length);
      if (return404) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      if (hex === expectedFork2Commitment) {
        // Return append + sha256 + BitcoinBlockHeaderAttestation
        const heightVar = encodeVarUintTest(expectedBlockHeight);
        const btcAtt = Buffer.concat([
          Buffer.from([0xf1]),
          encodeVarBytesTest(forkAppendArg),
          Buffer.from([0x08]),
          Buffer.from([0x00]),
          Buffer.from('0588960d73d71901', 'hex'),
          encodeVarBytesTest(heightVar),
        ]);
        res.writeHead(200, { 'Content-Type': 'application/vnd.opentimestamps.v1' });
        res.end(btcAtt);
        return;
      }
      // Fork 1 still pending (404)
      res.writeHead(404);
      res.end('Still pending');
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const calUrl = `http://127.0.0.1:${server.address().port}`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-ots-upgrade-'));
  const dbPath = path.join(tmpDir, 'recorder.db');
  const otsDir = path.join(tmpDir, 'ots');

  const recorder = createRecorder({
    dbPath,
    otsDir,
    otsMode: 'live',
    otsCalendarUrl: calUrl,
  });

  try {
    recorder.appendEvent(makeReq(1));
    const batch = await recorder.runBatch();
    assert.equal(batch.ots_anchor.status, 'pending');
    assert.equal(batch.ots_anchor.bitcoin_block_height, null);
    assert.ok(expectedFork1Commitment && expectedFork2Commitment);

    // 404 while pending -> upgraded: false, status: 'pending'
    const pendingRes = await recorder.upgradeBatch(batch.batch_id);
    assert.equal(pendingRes.upgraded, false);
    assert.equal(pendingRes.ots_anchor.status, 'pending');

    // Now calendar confirms fork 2
    return404 = false;
    const upgradedRes = await recorder.upgradeBatch(batch.batch_id);
    assert.equal(upgradedRes.upgraded, true);
    assert.equal(upgradedRes.ots_anchor.status, 'anchored');
    assert.equal(upgradedRes.ots_anchor.bitcoin_block_height, expectedBlockHeight);

    // Verify getBatch and getReceipts reflect upgraded anchor while batches table remains unchanged
    const fetchedBatch = recorder.getBatch(batch.batch_id);
    assert.equal(fetchedBatch.ots_anchor.status, 'anchored');
    assert.equal(fetchedBatch.ots_anchor.bitcoin_block_height, expectedBlockHeight);
    const rawBatchRow = recorder._db.prepare('SELECT ots_status, bitcoin_block_height FROM batches WHERE batch_id = ?').get(batch.batch_id);
    assert.equal(rawBatchRow.ots_status, 'pending');
    assert.equal(rawBatchRow.bitcoin_block_height, null);

    const bundle = recorder.getReceipts('evt_batch_0001');
    const verified = verifyReceiptBundle(bundle, { requireAnchored: true });
    assert.equal(verified.valid, true, JSON.stringify(verified.errors));

    // Updated .ots file on disk contains bitcoin attestation
    const diskOts = fs.readFileSync(path.join(otsDir, `${batch.batch_id}.ots`));
    const parsedDisk = parseOtsProof(diskOts);
    assert.equal(parsedDisk.valid, true);
    assert.equal(parsedDisk.attestations.some((a) => a.type === 'bitcoin' && a.block_height === expectedBlockHeight), true);

    // H-07: disallow unlisted calendar URLs in anchor and upgrade
    const client = createOtsClient({ defaultMode: 'live', calendarUrl: calUrl });
    await assert.rejects(
      () => client.anchor({ batchId: 'batch_evil', merkleRoot: batch.merkle_root, calendarUrl: 'http://169.254.169.254' }),
      (err) => err instanceof RecorderError && err.statusCode === 400 && err.errorCode === 'CALENDAR_URL_NOT_ALLOWED'
    );
    await assert.rejects(
      () => client.upgrade({ otsBytes: Buffer.from(batch.ots_anchor.ots_proof_base64, 'base64'), calendarUrl: 'https://evil.example.com' }),
      (err) => err instanceof RecorderError && err.statusCode === 400 && err.errorCode === 'CALENDAR_URL_NOT_ALLOWED'
    );

    // H-07: SSRF embedded PendingAttestation URI rejected by upgradeOtsProof
    const evilUri = Buffer.from('http://169.254.169.254/latest/meta-data', 'utf8');
    const evilAtt = Buffer.concat([
      Buffer.from([0x00]),
      Buffer.from('83dfe30d2ef90c8e', 'hex'),
      encodeVarBytesTest(encodeVarBytesTest(evilUri)),
    ]);
    const evilOts = frameOtsProof(Buffer.alloc(32, 0x11), evilAtt);
    await assert.rejects(
      () => upgradeOtsProof({ otsBytes: evilOts, transport: httpCalendarTransport() }),
      (err) => err instanceof RecorderError && err.statusCode === 400 && err.errorCode === 'CALENDAR_URL_NOT_ALLOWED'
    );
  } finally {
    recorder.close();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('H-17: runBatch writes no orphan .ots file or roots line if DB transaction fails', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-no-orphan-'));
  const dbPath = path.join(tmpDir, 'recorder.db');
  const otsDir = path.join(tmpDir, 'ots');
  const rootsFilePath = path.join(tmpDir, 'recorder-roots.jsonl');
  const recorder = createRecorder({
    dbPath,
    otsDir,
    rootsFilePath,
    otsMode: 'mock_calendar',
    allowMockOts: true,
  });

  try {
    recorder.appendEvent(makeReq(1));
    // Force batches insert to abort inside the DB transaction
    recorder._db.exec(`
      CREATE TRIGGER fail_batch_insert
      BEFORE INSERT ON batches
      BEGIN
        SELECT RAISE(ABORT, 'simulated DB failure');
      END;
    `);
    await assert.rejects(() => recorder.runBatch(), /simulated DB failure/);
    assert.equal(fs.existsSync(otsDir), false);
    assert.equal(fs.existsSync(rootsFilePath), false);
  } finally {
    recorder.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
