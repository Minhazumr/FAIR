'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFile, execFileSync, spawnSync } = require('node:child_process');
const { promisify } = require('node:util');
const execFileAsync = promisify(execFile);
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const { createRecorder, generateEd25519KeyPair, signPartyReceipt, verifyReceiptBundle } = require('../src');

const CLI_PATH = path.resolve(__dirname, '../src/cli.js');
const SCHEMAS_DIR = path.resolve(__dirname, '../../docs/schemas');

function makeEventReq(seqTag) {
  return {
    event_id: `evt_schema_${seqTag}`,
    commitment_id: 'cmt_tutor_0001',
    event_type: seqTag === '001' ? 'COMMITMENT_CREATED' : 'COMMITMENT_COMPLETED',
    actor_id: 'simdev_party_a_0001',
    party_a_id: 'simdev_party_a_0001',
    party_b_id: 'simdev_party_b_0002',
    party_a_pub_key: 'a'.repeat(64),
    party_b_pub_key: 'b'.repeat(64),
    rule_version: 'sha256:0c24818c31081156bc598dd3fa0fbeedd317be34002de36dd561df788e76874e',
    payload: {
      from_state: seqTag === '001' ? null : 'PROXIMITY_VERIFIED',
      to_state: seqTag === '001' ? 'CREATED' : 'COMPLETED',
      vertical: 'tutor_booking',
      vertical_outcome: seqTag === '001' ? null : 'TUTOR_SESSION_COMPLETED',
      distance_meters: seqTag === '001' ? null : 12.4,
      proof_method: seqTag === '001' ? null : 'ble_qr',
      reason: null,
    },
    occurred_at: new Date().toISOString(),
  };
}

test('verifyReceiptBundle rejects forged signatures, tampered OTS proof, and unbatched when requireBatched=true', async () => {
  const recorder = createRecorder({ dbPath: ':memory:', otsMode: 'mock_calendar', allowMockOts: true });
  try {
    const { receipts: unbatched } = recorder.appendEvent(makeEventReq('001'));
    assert.equal(verifyReceiptBundle(unbatched).valid, true);
    assert.equal(verifyReceiptBundle(unbatched, { requireBatched: true }).valid, false);

    await recorder.runBatch();
    const batched = recorder.getReceipts('evt_schema_001');
    assert.equal(verifyReceiptBundle(batched, { requireBatched: true }).valid, true);

    // Forge party_a signature
    const badSig = structuredClone(batched);
    badSig.party_a_receipt.signature = '0'.repeat(128);
    const sigCheck = verifyReceiptBundle(badSig);
    assert.equal(sigCheck.valid, false);
    assert.equal(sigCheck.party_a_signature_valid, false);
    assert.equal(sigCheck.party_b_signature_valid, true);

    // Tamper party_b party_id
    const badPartyB = structuredClone(batched);
    badPartyB.party_b_receipt.party_id = 'simdev_attacker_9999';
    const bCheck = verifyReceiptBundle(badPartyB);
    assert.equal(bCheck.valid, false);
    assert.equal(bCheck.party_b_signature_valid, false);

    // Tamper OTS base64 proof
    const badOts = structuredClone(batched);
    badOts.ots_anchor.ots_proof_base64 = Buffer.from('corrupted_ots_bytes').toString('base64');
    const otsCheck = verifyReceiptBundle(badOts);
    assert.equal(otsCheck.valid, false);
    assert.equal(otsCheck.ots_anchor_valid, false);
  } finally {
    recorder.close();
  }
});

test('CLI commands verify-chain, run-batch, inspect-event, verify-bundle, and verify-ots succeed', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-rec-cli-'));
  const dbPath = path.join(tmpDir, 'recorder.db');
  const otsDir = path.join(tmpDir, 'ots');
  const recorder = createRecorder({ dbPath, otsDir });
  recorder.appendEvent(makeEventReq('001'));
  recorder.appendEvent(makeEventReq('002'));
  recorder.close();

  try {
    const batchOut = JSON.parse(
      execFileSync(
        process.execPath,
        [CLI_PATH, 'run-batch', '--db', dbPath, '--ots-dir', otsDir, '--mode', 'mock_calendar', '--allow-mock-ots'],
        { encoding: 'utf8' }
      )
    );
    assert.equal(batchOut.status, 'batched');
    assert.equal(batchOut.event_count, 2);

    const chainOut = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, 'verify-chain', '--db', dbPath], { encoding: 'utf8' })
    );
    assert.equal(chainOut.valid, true);
    assert.equal(chainOut.checked_count, 2);

    const inspectOut = JSON.parse(
      execFileSync(
        process.execPath,
        [CLI_PATH, 'inspect-event', '--db', dbPath, '--event-id', 'evt_schema_001'],
        { encoding: 'utf8' }
      )
    );
    const bundlePath = path.join(tmpDir, 'bundle.json');
    fs.writeFileSync(bundlePath, JSON.stringify(inspectOut.receipts, null, 2));

    const verifyBundleOut = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, 'verify-bundle', bundlePath, '--require-batched'], {
        encoding: 'utf8',
      })
    );
    assert.equal(verifyBundleOut.valid, true);

    const otsPath = path.join(otsDir, `${batchOut.batch_id}.ots`);
    const verifyOtsOut = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, 'verify-ots', otsPath, '--root', batchOut.merkle_root], {
        encoding: 'utf8',
      })
    );
    assert.equal(verifyOtsOut.valid, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Generated RecorderEvent and ReceiptProofBundle payloads validate strictly against docs/schemas/*.schema.json', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-rec-schema-'));
  const recorder = createRecorder({ dbPath: ':memory:', otsMode: 'mock_calendar', allowMockOts: true });
  try {
    const r1 = recorder.appendEvent(makeEventReq('001'));
    const r2 = recorder.appendEvent(makeEventReq('002'));
    await recorder.runBatch();
    const b1 = recorder.getReceipts('evt_schema_001');
    const b2 = recorder.getReceipts('evt_schema_002');

    const payloadPath = path.join(tmpDir, 'artifacts.json');
    fs.writeFileSync(
      payloadPath,
      JSON.stringify({
        events: [r1.event, r2.event],
        bundles: [r1.receipts, b1, b2],
      })
    );

    const pyScript = `
import json, sys
import jsonschema

with open(sys.argv[1]) as f:
    event_schema = json.load(f)
with open(sys.argv[2]) as f:
    receipt_schema = json.load(f)
with open(sys.argv[3]) as f:
    data = json.load(f)

for ev in data["events"]:
    jsonschema.validate(instance=ev, schema=event_schema)
for bundle in data["bundles"]:
    jsonschema.validate(instance=bundle, schema=receipt_schema)
print("JSONSCHEMA_OK", len(data["events"]), len(data["bundles"]))
`;
    const out = execFileSync(
      'python3',
      [
        '-c',
        pyScript,
        path.join(SCHEMAS_DIR, 'recorder-event.schema.json'),
        path.join(SCHEMAS_DIR, 'receipt-proof.schema.json'),
        payloadPath,
      ],
      { encoding: 'utf8' }
    );
    assert.match(out, /JSONSCHEMA_OK 2 3/);
  } finally {
    recorder.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('H-05 & H-06: verifyReceiptBundle enforces requireAnchored and expectedRecorderPubKey, and CLI supports --recorder-pub-key and upgrade-batch', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-rec-h0506-'));
  const dbPath = path.join(tmpDir, 'recorder.db');
  const otsDir = path.join(tmpDir, 'ots');

  const server = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/digest') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const uri = Buffer.from(`http://127.0.0.1:${server.address().port}`, 'utf8');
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
    if (req.method === 'GET' && req.url.startsWith('/timestamp/')) {
      // Bitcoin attestation at block height 800001 (varuint: 0x81 0xea 0x30)
      const heightBytes = Buffer.from([0x81, 0xea, 0x30]);
      const payload = Buffer.concat([Buffer.from([heightBytes.length]), heightBytes]);
      const btc = Buffer.concat([
        Buffer.from([0x00]),
        Buffer.from('0588960d73d71901', 'hex'),
        payload,
      ]);
      res.writeHead(200, { 'Content-Type': 'application/vnd.opentimestamps.v1' });
      res.end(btc);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const calUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // 1) Mock bundle must fail requireAnchored=true
    const mockRec = createRecorder({ dbPath: ':memory:', otsMode: 'mock_calendar', allowMockOts: true });
    mockRec.appendEvent(makeEventReq('001'));
    await mockRec.runBatch();
    const mockBundle = mockRec.getReceipts('evt_schema_001');
    mockRec.close();

    assert.equal(verifyReceiptBundle(mockBundle, { requireBatched: true }).valid, true);
    const mockAnchoredCheck = verifyReceiptBundle(mockBundle, { requireAnchored: true });
    assert.equal(mockAnchoredCheck.valid, false);
    assert.equal(mockAnchoredCheck.ots_anchor_valid, false);

    // 2) Live pending bundle -> fail requireAnchored=true; after CLI upgrade-batch -> pass requireAnchored=true
    const liveRec = createRecorder({ dbPath, otsDir, otsMode: 'live', otsCalendarUrl: calUrl });
    liveRec.appendEvent(makeEventReq('001'));
    const recorderPubKey = liveRec.recorderPubKey;
    liveRec.close();

    const { stdout: batchStdout } = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'run-batch', '--db', dbPath, '--ots-dir', otsDir, '--mode', 'live', '--calendar-url', calUrl],
      { encoding: 'utf8' }
    );
    const batchOut = JSON.parse(batchStdout);
    assert.equal(batchOut.ots_anchor.status, 'pending');

    const inspectPending = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, 'inspect-event', '--db', dbPath, '--event-id', 'evt_schema_001'], {
        encoding: 'utf8',
      })
    );
    assert.equal(verifyReceiptBundle(inspectPending.receipts, { requireAnchored: true }).valid, false);

    // Tampered anchored status without bitcoin_block_height or bitcoin attestation in .ots -> invalid even without requireAnchored
    const fakeAnchored = structuredClone(inspectPending.receipts);
    fakeAnchored.ots_anchor.status = 'anchored';
    assert.equal(verifyReceiptBundle(fakeAnchored).valid, false);
    fakeAnchored.ots_anchor.bitcoin_block_height = 800001;
    assert.equal(verifyReceiptBundle(fakeAnchored).valid, false);

    // CLI upgrade-batch
    const { stdout: upgradeStdout } = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'upgrade-batch', '--db', dbPath, '--batch-id', batchOut.batch_id, '--ots-dir', otsDir, '--calendar-url', calUrl],
      { encoding: 'utf8' }
    );
    const upgradeOut = JSON.parse(upgradeStdout);
    assert.equal(upgradeOut.upgraded, true);
    assert.equal(upgradeOut.ots_anchor.status, 'anchored');
    assert.equal(upgradeOut.ots_anchor.bitcoin_block_height, 800001);

    const inspectAnchored = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, 'inspect-event', '--db', dbPath, '--event-id', 'evt_schema_001'], {
        encoding: 'utf8',
      })
    );
    const anchoredBundlePath = path.join(tmpDir, 'anchored-bundle.json');
    fs.writeFileSync(anchoredBundlePath, JSON.stringify(inspectAnchored.receipts, null, 2));

    // verify-bundle with --require-anchored and --recorder-pub-key
    const cliOk = JSON.parse(
      execFileSync(
        process.execPath,
        [CLI_PATH, 'verify-bundle', anchoredBundlePath, '--require-anchored', '--recorder-pub-key', recorderPubKey],
        { encoding: 'utf8' }
      )
    );
    assert.equal(cliOk.valid, true);

    // H-06: attacker signs bundle with attacker's own key -> rejected when expectedRecorderPubKey is pinned
    const attackerKp = generateEd25519KeyPair();
    const attackerBundle = structuredClone(inspectAnchored.receipts);
    attackerBundle.recorder_pub_key = attackerKp.publicKeyHex;
    attackerBundle.party_a_receipt = signPartyReceipt({
      privateKey: attackerKp.privateKey,
      commitment_id: attackerBundle.commitment_id,
      event_hash: attackerBundle.event_hash,
      event_id: attackerBundle.event_id,
      event_type: attackerBundle.event_type,
      issued_at: attackerBundle.issued_at,
      party_id: attackerBundle.party_a_receipt.party_id,
      receipt_id: attackerBundle.party_a_receipt.receipt_id,
      role: 'party_a',
      seq: attackerBundle.seq,
    });
    attackerBundle.party_b_receipt = signPartyReceipt({
      privateKey: attackerKp.privateKey,
      commitment_id: attackerBundle.commitment_id,
      event_hash: attackerBundle.event_hash,
      event_id: attackerBundle.event_id,
      event_type: attackerBundle.event_type,
      issued_at: attackerBundle.issued_at,
      party_id: attackerBundle.party_b_receipt.party_id,
      receipt_id: attackerBundle.party_b_receipt.receipt_id,
      role: 'party_b',
      seq: attackerBundle.seq,
    });

    assert.equal(verifyReceiptBundle(attackerBundle).valid, true);
    const pinnedCheck = verifyReceiptBundle(attackerBundle, { expectedRecorderPubKey: recorderPubKey });
    assert.equal(pinnedCheck.valid, false);
    assert.equal(pinnedCheck.party_a_signature_valid, false);
    assert.equal(pinnedCheck.party_b_signature_valid, false);

    // Also verify CLI FAIR_RECORDER_PUB_KEY rejects wrong key with exit code 1
    const wrongKeyPath = path.join(tmpDir, 'attacker-bundle.json');
    fs.writeFileSync(wrongKeyPath, JSON.stringify(attackerBundle, null, 2));
    const cliFail = spawnSync(process.execPath, [CLI_PATH, 'verify-bundle', wrongKeyPath], {
      encoding: 'utf8',
      env: { ...process.env, FAIR_RECORDER_PUB_KEY: recorderPubKey },
    });
    assert.equal(cliFail.status, 1);
    assert.equal(JSON.parse(cliFail.stdout).valid, false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
