'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  createRecorder,
  parseOtsProof,
  verifyOtsBinary,
  verifyReceiptBundle,
} = require('../src');

const SKIP_REASON =
  process.env.FAIR_RUN_TESTNET_OTS === '1'
    ? false
    : 'Set FAIR_RUN_TESTNET_OTS=1 to run live testnet calendar integration test';

test('live testnet OTS calendar integration: runBatch submits digest and upgradeBatch checks attestation', { skip: SKIP_REASON }, async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-ots-testnet-'));
  const dbPath = path.join(tmpDir, 'recorder.db');
  const otsDir = path.join(tmpDir, 'ots');
  const recorder = createRecorder({
    dbPath,
    otsDir,
    otsMode: 'testnet',
    otsTimeoutMs: 15000,
  });

  try {
    const { event } = recorder.appendEvent({
      commitment_id: 'cmt_testnet_ots_0001',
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
    });

    const batch = await recorder.runBatch({ mode: 'testnet' });
    assert.equal(batch.status, 'batched');
    assert.equal(batch.event_count, 1);
    assert.equal(batch.ots_anchor.mode, 'testnet');
    assert.equal(batch.ots_anchor.status, 'pending');
    assert.equal(batch.ots_anchor.calendar_url, 'https://testnet.calendar.opentimestamps.org');

    const otsBytes = Buffer.from(batch.ots_anchor.ots_proof_base64, 'base64');
    const otsCheck = verifyOtsBinary(otsBytes, { expectedMerkleRoot: batch.merkle_root });
    assert.equal(otsCheck.valid, true, otsCheck.error || 'OTS binary check failed');

    const parsed = parseOtsProof(otsBytes);
    assert.equal(parsed.valid, true);
    assert.ok(
      parsed.attestations.some(
        (att) =>
          att.type === 'pending' &&
          typeof att.calendar_url === 'string' &&
          att.calendar_url.startsWith('https://') &&
          att.calendar_url.includes('testnet')
      ),
      `Expected PendingAttestation pointing to real testnet calendar, got: ${JSON.stringify(parsed.attestations)}`
    );

    const batchedReceipts = recorder.getReceipts(event.event_id);
    assert.equal(verifyReceiptBundle(batchedReceipts, { requireBatched: true }).valid, true);
    assert.equal(verifyReceiptBundle(batchedReceipts, { requireAnchored: true }).valid, false);

    const upgradeResult = await recorder.upgradeBatch(batch.batch_id);
    assert.ok(['pending', 'anchored'].includes(upgradeResult.ots_anchor.status));
    if (upgradeResult.ots_anchor.status === 'anchored') {
      assert.equal(upgradeResult.upgraded, true);
      assert.ok(Number.isInteger(upgradeResult.ots_anchor.bitcoin_block_height));
      assert.ok(upgradeResult.ots_anchor.bitcoin_block_height > 0);
      const upgradedReceipts = recorder.getReceipts(event.event_id);
      assert.equal(verifyReceiptBundle(upgradedReceipts, { requireAnchored: true }).valid, true);
    } else {
      assert.equal(upgradeResult.upgraded, false);
      assert.equal(upgradeResult.ots_anchor.bitcoin_block_height, null);
    }
  } finally {
    recorder.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
