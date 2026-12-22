'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { runSimulation } = require('../src/runner');
const { exportSimulationArtifacts } = require('../src/dataset-exporter');
const { SchemaValidator } = require('../src/schema-validator');

describe('Simulation Harness E2E (Integrated Backend + Mock-OTS Recorder)', () => {
  it('runs all FSM branches across all 3 verticals, exports schema-validated JSONL, and passes 100% invariants', async () => {
    const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-sim-e2e-out-'));
    try {
      const simResult = await runSimulation({
        count: 30,
        userCount: 12,
        seed: 20261299,
        batchEvery: 15,
        verifyViaHttp: true,
      });

      assert.equal(simResult.commitmentCount, 30);
      assert.equal(simResult.invariantReport.passed, true, simResult.invariantReport.violations.join('\n'));
      assert.equal(simResult.invariantReport.summary.zero_invalid_fsm_transitions, true);
      assert.equal(simResult.invariantReport.summary.receipt_verification_rate, 1.0);
      assert.equal(simResult.invariantReport.summary.zero_missing_recorder_events, true);
      assert.equal(simResult.invariantReport.summary.schema_validation_pass_rate, 1.0);
      assert.equal(simResult.invariantReport.summary.rule_version_determinism_rate, 1.0);
      assert.equal(simResult.invariantReport.summary.mock_ots_only, true);
      assert.equal(simResult.invariantReport.summary.scoring_stub_empty_invariant, true);

      // Confirm all 3 verticals and all 7 terminal states were exercised
      assert.ok(simResult.verticalCounts.textbook_exchange >= 1);
      assert.ok(simResult.verticalCounts.equipment_loan >= 1);
      assert.ok(simResult.verticalCounts.tutor_booking >= 1);
      assert.equal(Object.keys(simResult.outcomeCounts).length, 7);

      const exported = exportSimulationArtifacts(simResult, { outDir: tmpOut });
      assert.equal(exported.datasetLines, 30);
      assert.equal(exported.eventLines, simResult.eventCount);
      assert.equal(exported.batchLines, simResult.batchCount);

      // Re-parse dataset.jsonl and verify schema validity line-by-line
      const validator = new SchemaValidator();
      const lines = fs
        .readFileSync(exported.datasetPath, 'utf8')
        .trim()
        .split('\n');
      assert.equal(lines.length, 30);
      for (const line of lines) {
        const parsed = JSON.parse(line);
        assert.equal(validator.validate(parsed.commitment, 'commitment.schema.json').valid, true);
        if (parsed.proximity_proof) {
          assert.equal(
            validator.validate(parsed.proximity_proof, 'proximity-proof.schema.json').valid,
            true
          );
        }
        assert.equal(
          validator.validate(parsed.scoring_stub, 'scoring-stub.schema.json', 'ScoringOutput').valid,
          true
        );
      }
    } finally {
      fs.rmSync(tmpOut, { recursive: true, force: true });
    }
  });
});
