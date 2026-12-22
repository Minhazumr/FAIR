#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createRecorder, verifyReceiptBundle } = require('../src');

const FIXTURES_DIR = path.resolve(__dirname, '../fixtures');
const DETERMINISTIC_SEED = '1111111111111111111111111111111111111111111111111111111111111111';

async function main() {
  fs.mkdirSync(FIXTURES_DIR, { recursive: true });

  const timestamps = [
    '2026-12-09T09:45:00.000Z',
    '2026-12-09T09:50:00.000Z',
    '2026-12-09T09:55:00.000Z',
    '2026-12-09T10:00:00.000Z',
  ];
  let clockIdx = 0;

  const recorder = createRecorder({
    dbPath: ':memory:',
    keySeed: DETERMINISTIC_SEED,
    otsMode: 'mock_calendar',
    otsDir: FIXTURES_DIR,
    now: () => {
      const ts = timestamps[Math.min(clockIdx, timestamps.length - 1)];
      clockIdx += 1;
      return new Date(ts);
    },
  });

  try {
    const r1 = recorder.appendEvent({
      event_id: 'evt_golden_0001',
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
      occurred_at: '2026-12-09T09:45:00Z',
    });

    const r2 = recorder.appendEvent({
      event_id: 'evt_golden_0002',
      commitment_id: 'cmt_textbook_0001',
      event_type: 'ANCHOR_DROPPED',
      actor_id: 'simdev_party_a_0001',
      party_a_id: 'simdev_party_a_0001',
      party_b_id: 'simdev_party_b_0002',
      party_a_pub_key: 'a'.repeat(64),
      party_b_pub_key: 'b'.repeat(64),
      rule_version: 'sha256:d7e697f22e1a8b2a83a68474d6f862fbf12369717c3bbccd2a5ef3212d6cb64b',
      payload: {
        from_state: 'CREATED',
        to_state: 'ANCHOR_DROPPED',
        vertical: 'textbook_exchange',
        vertical_outcome: null,
      },
      occurred_at: '2026-12-09T09:50:00Z',
    });

    const r3 = recorder.appendEvent({
      event_id: 'evt_golden_0003',
      commitment_id: 'cmt_textbook_0001',
      event_type: 'COMMITMENT_COMPLETED',
      actor_id: 'simdev_party_b_0002',
      party_a_id: 'simdev_party_a_0001',
      party_b_id: 'simdev_party_b_0002',
      party_a_pub_key: 'a'.repeat(64),
      party_b_pub_key: 'b'.repeat(64),
      rule_version: 'sha256:d7e697f22e1a8b2a83a68474d6f862fbf12369717c3bbccd2a5ef3212d6cb64b',
      payload: {
        from_state: 'PROXIMITY_VERIFIED',
        to_state: 'COMPLETED',
        vertical: 'textbook_exchange',
        vertical_outcome: 'TEXTBOOK_EXCHANGED',
        distance_meters: 14.2,
        proof_method: 'ble_qr',
      },
      occurred_at: '2026-12-09T09:55:00Z',
    });

    const batchSummary = await recorder.runBatch();
    const b1 = recorder.getReceipts('evt_golden_0001');
    const b2 = recorder.getReceipts('evt_golden_0002');
    const b3 = recorder.getReceipts('evt_golden_0003');

    for (const bundle of [b1, b2, b3]) {
      const check = verifyReceiptBundle(bundle, { requireBatched: true });
      if (!check.valid) {
        throw new Error(`Golden bundle failed verification: ${check.errors.join('; ')}`);
      }
    }

    const writeJson = (name, obj) => {
      fs.writeFileSync(path.join(FIXTURES_DIR, name), JSON.stringify(obj, null, 2) + '\n');
    };

    writeJson('recorder-event.seq1.golden.json', r1.event);
    writeJson('recorder-event.seq2.golden.json', r2.event);
    writeJson('recorder-event.seq3.golden.json', r3.event);
    writeJson('receipt-bundle.seq1.unbatched.golden.json', r1.receipts);
    writeJson('receipt-bundle.seq1.batched.golden.json', b1);
    writeJson('receipt-bundle.seq2.batched.golden.json', b2);
    writeJson('receipt-bundle.seq3.batched.golden.json', b3);
    writeJson('batch-summary.golden.json', batchSummary);

    // Rename generated .ots to stable golden filename as well
    const generatedOts = path.join(FIXTURES_DIR, `${batchSummary.batch_id}.ots`);
    const goldenOts = path.join(FIXTURES_DIR, 'batch.golden.ots');
    if (fs.existsSync(generatedOts)) {
      fs.renameSync(generatedOts, goldenOts);
    }

    console.log('Generated golden fixtures in', FIXTURES_DIR);
  } finally {
    recorder.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
