'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { SchemaValidator } = require('./schema-validator');

/**
 * Validate and export the simulation dataset (JSONL) and invariant report (JSON + Markdown).
 * @param {object} simResult
 * @param {{ outDir?: string, validator?: SchemaValidator }} [options]
 */
function exportSimulationArtifacts(simResult, options = {}) {
  const outDir = options.outDir || path.resolve(__dirname, '..', 'output');
  const validator = options.validator || new SchemaValidator();
  fs.mkdirSync(outDir, { recursive: true });

  const datasetPath = path.join(outDir, 'dataset.jsonl');
  const eventsPath = path.join(outDir, 'events.jsonl');
  const batchesPath = path.join(outDir, 'batches.jsonl');
  const reportJsonPath = path.join(outDir, 'invariant-report.json');
  const reportMdPath = path.join(outDir, 'invariant-report.md');

  const datasetLines = [];
  const eventLines = [];
  let validatedRecords = 0;

  for (const rec of simResult.records) {
    // Re-validate every schema-governed artifact prior to export
    const cmtCheck = validator.validate(rec.commitment, 'commitment.schema.json');
    if (!cmtCheck.valid) {
      throw new Error(`Export blocked: invalid commitment ${rec.commitment.commitment_id}: ${cmtCheck.errors.join('; ')}`);
    }
    if (rec.proximity_proof) {
      const ppCheck = validator.validate(rec.proximity_proof, 'proximity-proof.schema.json');
      if (!ppCheck.valid) {
        throw new Error(`Export blocked: invalid proximity_proof ${rec.commitment.commitment_id}: ${ppCheck.errors.join('; ')}`);
      }
    }
    for (const ev of rec.events) {
      const evCheck = validator.validate(ev, 'recorder-event.schema.json');
      if (!evCheck.valid) {
        throw new Error(`Export blocked: invalid event ${ev.event_id}: ${evCheck.errors.join('; ')}`);
      }
    }
    for (const bundle of rec.receipts) {
      const rcptCheck = validator.validate(bundle, 'receipt-proof.schema.json');
      if (!rcptCheck.valid) {
        throw new Error(`Export blocked: invalid receipt ${bundle.event_id}: ${rcptCheck.errors.join('; ')}`);
      }
    }
    const stubCheck = validator.validate(
      rec.scoring_stub,
      'scoring-stub.schema.json',
      'ScoringOutput'
    );
    if (!stubCheck.valid) {
      throw new Error(`Export blocked: invalid scoring_stub ${rec.commitment.commitment_id}: ${stubCheck.errors.join('; ')}`);
    }

    const row = {
      schema_version: rec.schema_version,
      sim_seed: rec.sim_seed,
      scenario_type: rec.scenario_type,
      commitment: rec.commitment,
      rule_version: rec.rule_version,
      proximity_proof: rec.proximity_proof,
      fsm_outcome: rec.fsm_outcome,
      events: rec.events,
      merkle_roots: rec.merkle_roots,
      receipts: rec.receipts,
      scoring_stub: rec.scoring_stub,
    };
    datasetLines.push(JSON.stringify(row));
    validatedRecords += 1;

    for (let idx = 0; idx < rec.events.length; idx += 1) {
      eventLines.push(
        JSON.stringify({
          event: rec.events[idx],
          receipts: rec.receipts[idx],
        })
      );
    }
  }

  const batchLines = simResult.batches.map((b) => JSON.stringify(b));

  fs.writeFileSync(datasetPath, datasetLines.join('\n') + (datasetLines.length ? '\n' : ''), 'utf8');
  fs.writeFileSync(eventsPath, eventLines.join('\n') + (eventLines.length ? '\n' : ''), 'utf8');
  fs.writeFileSync(batchesPath, batchLines.join('\n') + (batchLines.length ? '\n' : ''), 'utf8');

  const datasetBytes = fs.statSync(datasetPath).size;
  const eventsBytes = fs.statSync(eventsPath).size;
  const batchesBytes = fs.statSync(batchesPath).size;

  const fullReport = {
    spec_version: '1.0.0',
    ots_mode: 'mock_calendar',
    seed: simResult.seed,
    user_count: simResult.userCount,
    commitment_count: simResult.commitmentCount,
    event_count: simResult.eventCount,
    batch_count: simResult.batchCount,
    equipment_return_trips: simResult.equipmentReturnTrips,
    vertical_counts: simResult.verticalCounts,
    outcome_counts: simResult.outcomeCounts,
    scenario_counts: simResult.scenarioCounts,
    dataset_files: {
      'dataset.jsonl': { lines: validatedRecords, bytes: datasetBytes },
      'events.jsonl': { lines: eventLines.length, bytes: eventsBytes },
      'batches.jsonl': { lines: batchLines.length, bytes: batchesBytes },
    },
    invariant_report: simResult.invariantReport,
  };

  fs.writeFileSync(reportJsonPath, JSON.stringify(fullReport, null, 2) + '\n', 'utf8');

  const inv = simResult.invariantReport;
  const mdLines = [
    '# FAIR Protocol Phase 1 Simulation Invariant Report',
    '',
    `- **Spec Version:** \`1.0.0\``,
    `- **OTS Mode:** \`mock_calendar\` (local fast-batch, zero external network calls)`,
    `- **PRNG Seed:** \`${simResult.seed}\``,
    `- **Synthetic Users:** ${simResult.userCount}`,
    `- **Total Commitments Simulated:** ${simResult.commitmentCount}`,
    `- **Equipment Return Trips (\`parent_commitment_id\`):** ${simResult.equipmentReturnTrips}`,
    `- **Total Recorder Events:** ${simResult.eventCount}`,
    `- **Total Merkle Batches:** ${simResult.batchCount}`,
    `- **Overall Invariant Status:** **${inv.passed ? 'PASS' : 'FAIL'}**`,
    '',
    '## Invariant Verification Summary',
    '',
    '| Invariant | Result | Observed Metric |',
    '| :--- | :--- | :--- |',
    `| Zero Invalid FSM Transitions | ${inv.summary.zero_invalid_fsm_transitions ? 'PASS' : 'FAIL'} | ${inv.stats.invalid_fsm_transitions} invalid transitions; ${inv.stats.negative_probes_checked} negative probes (${inv.stats.negative_probe_failures} failed) |`,
    `| 100% Receipt Verification (Ed25519 + Merkle + OTS) | ${inv.summary.receipt_verification_rate === 1 ? 'PASS' : 'FAIL'} | ${(inv.summary.receipt_verification_rate * 100).toFixed(1)}% (${inv.stats.receipt_verification_failures} offline failures, ${inv.stats.http_receipt_verification_failures} HTTP failures) |`,
    `| Zero Missing Recorder Events (1:1 Parity & Hash Chain) | ${inv.summary.zero_missing_recorder_events ? 'PASS' : 'FAIL'} | ${inv.stats.missing_recorder_events} missing; ${inv.stats.chain_integrity_errors} chain errors |`,
    `| 100% Schema Validation Pass Rate | ${inv.summary.schema_validation_pass_rate === 1 ? 'PASS' : 'FAIL'} | ${inv.stats.schema_validation_errors} schema errors |`,
    `| 100% \`rule_version\` Pinning Determinism | ${inv.summary.rule_version_determinism_rate === 1 ? 'PASS' : 'FAIL'} | ${inv.stats.rule_version_mismatches} mismatches |`,
    `| Mock-OTS Only & Valid \`.ots\` Binaries | ${inv.summary.mock_ots_only ? 'PASS' : 'FAIL'} | ${inv.stats.non_mock_ots_violations} non-mock; ${inv.stats.ots_binary_failures} binary errors |`,
    `| Empty Scoring Stub Invariant | ${inv.summary.scoring_stub_empty_invariant ? 'PASS' : 'FAIL'} | ${inv.stats.scoring_stub_violations} violations |`,
    '',
    '## Vertical Distribution',
    '',
    ...Object.entries(simResult.verticalCounts).map(
      ([k, v]) => `- \`${k}\`: ${v} (${((v / simResult.commitmentCount) * 100).toFixed(1)}%)`
    ),
    '',
    '## FSM Terminal Outcome Distribution',
    '',
    ...Object.entries(simResult.outcomeCounts).map(
      ([k, v]) => `- \`${k}\`: ${v} (${((v / simResult.commitmentCount) * 100).toFixed(1)}%)`
    ),
    '',
    '## Scenario Path Breakdown',
    '',
    ...Object.entries(simResult.scenarioCounts).map(([k, v]) => `- \`${k}\`: ${v}`),
    '',
    '## Exported Dataset Artifacts',
    '',
    `- \`dataset.jsonl\`: ${validatedRecords} commitment records (${datasetBytes} bytes)`,
    `- \`events.jsonl\`: ${eventLines.length} event+receipt records (${eventsBytes} bytes)`,
    `- \`batches.jsonl\`: ${batchLines.length} Merkle batch summaries (${batchesBytes} bytes)`,
    '',
  ];

  fs.writeFileSync(reportMdPath, mdLines.join('\n'), 'utf8');

  return {
    outDir,
    datasetPath,
    eventsPath,
    batchesPath,
    reportJsonPath,
    reportMdPath,
    datasetLines: validatedRecords,
    datasetBytes,
    eventLines: eventLines.length,
    eventsBytes,
    batchLines: batchLines.length,
    batchesBytes,
    fullReport,
  };
}

module.exports = {
  exportSimulationArtifacts,
};
