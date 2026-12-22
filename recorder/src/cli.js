#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const { createRecorder } = require('./recorder');
const { verifyReceiptBundle, verifyBatchSummarySignature, verifyOtsBinary } = require('./verify');

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    } else {
      positionals.push(arg);
    }
  }
  return { command: positionals[0] || null, args: positionals.slice(1), flags };
}

function printUsage() {
  console.error([
    'Usage:',
    '  fair-recorder verify-bundle <bundle.json> [--require-batched] [--require-anchored] [--recorder-pub-key <hex>]',
    '  fair-recorder verify-batch (<batch.json> | --db <recorder.db> --batch-id <batch_id>) [--ed25519-pub-key <hex>] [--mldsa-pub-key <b64>]',
    '  fair-recorder verify-chain --db <recorder.db>',
    '  fair-recorder verify-ots <proof.ots> [--root sha256:...]',
    '  fair-recorder run-batch --db <recorder.db> [--mode testnet|live|mock_calendar] [--allow-mock-ots] [--calendar-url <url>] [--ots-dir <dir>]',
    '  fair-recorder upgrade-batch --db <recorder.db> --batch-id <batch_id> [--calendar-url <url>] [--ots-dir <dir>]',
    '  fair-recorder inspect-event --db <recorder.db> --event-id <event_id>',
  ].join('\n'));
}

async function main() {
  const { command, args, flags } = parseArgs(process.argv.slice(2));

  if (!command || flags.help) {
    printUsage();
    process.exit(command ? 0 : 2);
  }

  if (command === 'verify-bundle') {
    const filePath = args[0] || flags.file;
    if (!filePath) {
      printUsage();
      process.exit(2);
    }
    const bundle = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    const expectedRecorderPubKey =
      typeof flags['recorder-pub-key'] === 'string'
        ? flags['recorder-pub-key']
        : (process.env.FAIR_RECORDER_PUB_KEY || null);
    const result = verifyReceiptBundle(bundle, {
      requireBatched: Boolean(flags['require-batched']),
      requireAnchored: Boolean(flags['require-anchored']),
      expectedRecorderPubKey,
    });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  if (command === 'verify-batch') {
    const filePath = args[0] || flags.file;
    let expectedEd25519PubKey =
      typeof flags['ed25519-pub-key'] === 'string'
        ? flags['ed25519-pub-key']
        : typeof flags['recorder-pub-key'] === 'string'
          ? flags['recorder-pub-key']
          : (process.env.FAIR_RECORDER_PUB_KEY || null);
    let expectedMldsaPubKey =
      typeof flags['mldsa-pub-key'] === 'string'
        ? flags['mldsa-pub-key']
        : typeof flags['pq-pub-key'] === 'string'
          ? flags['pq-pub-key']
          : (process.env.FAIR_RECORDER_PQ_PUB_KEY || null);

    let batchSummary = null;
    if (filePath) {
      batchSummary = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } else if (typeof flags.db === 'string') {
      const batchId = typeof flags['batch-id'] === 'string' ? flags['batch-id'] : null;
      if (!batchId) {
        printUsage();
        process.exit(2);
      }
      const recorder = createRecorder({ dbPath: flags.db });
      try {
        batchSummary = recorder.getBatch(batchId);
        if (!batchSummary) {
          console.log(JSON.stringify({ valid: false, error: 'Batch not found', batch_id: batchId }, null, 2));
          process.exit(1);
        }
        if (!expectedEd25519PubKey) {
          expectedEd25519PubKey = recorder.recorderPubKey;
        }
        if (!expectedMldsaPubKey) {
          expectedMldsaPubKey = recorder.recorderPqPubKey;
        }
      } finally {
        recorder.close();
      }
    } else {
      printUsage();
      process.exit(2);
    }

    const result = verifyBatchSummarySignature(batchSummary, {
      expectedEd25519PubKey,
      expectedMldsaPubKey,
    });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  if (command === 'verify-ots') {
    const filePath = args[0] || flags.file;
    if (!filePath) {
      printUsage();
      process.exit(2);
    }
    const otsBytes = fs.readFileSync(filePath);
    const result = verifyOtsBinary(otsBytes, {
      expectedMerkleRoot: typeof flags.root === 'string' ? flags.root : null,
    });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  if (command === 'verify-chain') {
    if (typeof flags.db !== 'string') {
      printUsage();
      process.exit(2);
    }
    const recorder = createRecorder({ dbPath: flags.db });
    try {
      const result = recorder.verifyChain();
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.valid ? 0 : 1);
    } finally {
      recorder.close();
    }
  }

  if (command === 'run-batch') {
    if (typeof flags.db !== 'string') {
      printUsage();
      process.exit(2);
    }
    const recorder = createRecorder({
      dbPath: flags.db,
      otsMode: typeof flags.mode === 'string' ? flags.mode : 'testnet',
      allowMockOts: Boolean(flags['allow-mock-ots']),
      otsCalendarUrl: typeof flags['calendar-url'] === 'string' ? flags['calendar-url'] : null,
      otsDir: typeof flags['ots-dir'] === 'string' ? flags['ots-dir'] : undefined,
    });
    try {
      const summary = await recorder.runBatch();
      console.log(JSON.stringify(summary, null, 2));
      process.exit(0);
    } finally {
      recorder.close();
    }
  }

  if (command === 'upgrade-batch') {
    const batchId = typeof flags['batch-id'] === 'string' ? flags['batch-id'] : args[0];
    if (typeof flags.db !== 'string' || !batchId) {
      printUsage();
      process.exit(2);
    }
    const calendarUrl = typeof flags['calendar-url'] === 'string' ? flags['calendar-url'] : null;
    const recorder = createRecorder({
      dbPath: flags.db,
      otsCalendarUrl: calendarUrl,
      otsDir: typeof flags['ots-dir'] === 'string' ? flags['ots-dir'] : undefined,
    });
    try {
      const summary = await recorder.upgradeBatch(batchId, { calendarUrl });
      console.log(JSON.stringify(summary, null, 2));
      process.exit(0);
    } finally {
      recorder.close();
    }
  }

  if (command === 'inspect-event') {
    if (typeof flags.db !== 'string' || typeof flags['event-id'] !== 'string') {
      printUsage();
      process.exit(2);
    }
    const recorder = createRecorder({ dbPath: flags.db });
    try {
      const event = recorder.getEvent(flags['event-id']);
      const receipts = recorder.getReceipts(flags['event-id']);
      if (!event) {
        console.log(JSON.stringify({ error: 'Event not found', event_id: flags['event-id'] }, null, 2));
        process.exit(1);
      }
      console.log(JSON.stringify({ event, receipts }, null, 2));
      process.exit(0);
    } finally {
      recorder.close();
    }
  }

  console.error(`Unknown command: ${command}`);
  printUsage();
  process.exit(2);
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});
