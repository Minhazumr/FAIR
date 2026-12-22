'use strict';

const path = require('node:path');
const { runSimulation } = require('./runner');
const { exportSimulationArtifacts } = require('./dataset-exporter');

function parseArgs(argv) {
  const opts = {
    count: 540,
    userCount: 40,
    seed: 20261210,
    batchEvery: 50,
    outDir: path.resolve(__dirname, '..', 'output'),
    verifyViaHttp: true,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--count' && argv[i + 1]) {
      opts.count = Number(argv[++i]);
    } else if (arg === '--users' && argv[i + 1]) {
      opts.userCount = Number(argv[++i]);
    } else if (arg === '--seed' && argv[i + 1]) {
      opts.seed = Number(argv[++i]);
    } else if (arg === '--batch-every' && argv[i + 1]) {
      opts.batchEvery = Number(argv[++i]);
    } else if (arg === '--out-dir' && argv[i + 1]) {
      opts.outDir = path.resolve(argv[++i]);
    } else if (arg === '--no-http-verify') {
      opts.verifyViaHttp = false;
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: node sim/src/cli.js [--count 540] [--users 40] [--seed 20261210] [--batch-every 50] [--out-dir sim/output]'
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const t0 = Date.now();
  const simResult = await runSimulation({
    count: opts.count,
    userCount: opts.userCount,
    seed: opts.seed,
    batchEvery: opts.batchEvery,
    verifyViaHttp: opts.verifyViaHttp,
  });

  const exported = exportSimulationArtifacts(simResult, { outDir: opts.outDir });
  const elapsedMs = Date.now() - t0;

  console.log(
    JSON.stringify(
      {
        status: simResult.invariantReport.passed ? 'PASS' : 'FAIL',
        elapsed_ms: elapsedMs,
        commitments_simulated: simResult.commitmentCount,
        events_logged: simResult.eventCount,
        merkle_batches: simResult.batchCount,
        vertical_counts: simResult.verticalCounts,
        outcome_counts: simResult.outcomeCounts,
        invariant_summary: simResult.invariantReport.summary,
        violations: simResult.invariantReport.violations,
        dataset_files: exported.fullReport.dataset_files,
        out_dir: exported.outDir,
      },
      null,
      2
    )
  );

  if (!simResult.invariantReport.passed) {
    process.exitCode = 1;
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error('FAIR simulation failed:', err);
    process.exit(1);
  });
}

module.exports = {
  parseArgs,
  main,
};
