'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startServer } = require('../../backend/src/server');
const { verifyReceiptBundle } = require('../../recorder/src');
const { SchemaValidator, computeRuleVersion } = require('./schema-validator');
const { generateWorkload } = require('./generator');
const { verifyAllInvariants } = require('./invariants');

const SIM_CLIENT_KEY = 'sim-client-key-0001';
const SIM_SERVICE_KEY = 'sim-service-key-0001';
const SIM_ADMIN_KEY = 'sim-admin-key-0001';

async function httpJson(baseUrl, method, urlPath, body, apiKey) {
  const headers = {};
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (apiKey) {
    headers['X-API-Key'] = apiKey;
  }
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let parsed = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
  }
  return {
    status: res.status,
    body: parsed,
  };
}

function assertStatus(res, expectedStatus, context) {
  if (res.status !== expectedStatus) {
    throw new Error(
      `${context}: expected HTTP ${expectedStatus}, got ${res.status} (${JSON.stringify(res.body)})`
    );
  }
}

/**
 * Execute an end-to-end simulation against the live integrated backend + recorder
 * stack in local fast-batch + mock_calendar OTS mode.
 *
 * @param {{
 *   count?: number,
 *   userCount?: number,
 *   seed?: number,
 *   batchEvery?: number,
 *   batchIntervalSeconds?: number,
 *   runtimeDir?: string,
 *   keepRuntimeDir?: boolean,
 *   verifyViaHttp?: boolean
 * }} [options]
 */
async function runSimulation(options = {}) {
  const count = options.count ?? 540;
  const userCount = options.userCount ?? 40;
  const seed = options.seed ?? 20261210;
  const batchEvery = options.batchEvery ?? 50;
  const batchIntervalSeconds = options.batchIntervalSeconds ?? 2;
  const verifyViaHttp = options.verifyViaHttp !== false;

  const ownedTempDir = !options.runtimeDir;
  const runtimeDir =
    options.runtimeDir || fs.mkdtempSync(path.join(os.tmpdir(), 'fair-sim-'));
  fs.mkdirSync(runtimeDir, { recursive: true });

  const dbPath = path.join(runtimeDir, 'fair.db');
  const recorderDbPath = path.join(runtimeDir, 'recorder.db');
  const otsDir = path.join(runtimeDir, 'ots');

  const validator = new SchemaValidator();
  let running = null;

  try {
    running = await startServer({
      port: 0,
      host: '127.0.0.1',
      dbPath,
      recorderDbPath,
      otsDir,
      otsMode: 'mock_calendar',
      allowMockOts: true,
      allowOccurredAtSkew: true,
      batchIntervalSeconds,
      testClockOverride: true,
      rateLimitMax: 1000000,
      rateLimitWindowMs: 60000,
      apiKeys: {
        client: SIM_CLIENT_KEY,
        service: SIM_SERVICE_KEY,
        admin: SIM_ADMIN_KEY,
      },
    });
    const baseUrl = `http://127.0.0.1:${running.address.port}`;

    // 1. Verify /health confirms mock_calendar OTS mode and healthy subsystems
    const healthRes = await httpJson(baseUrl, 'GET', '/health');
    assertStatus(healthRes, 200, 'GET /health');
    if (
      healthRes.body.status !== 'ok' ||
      healthRes.body.subsystems?.ots_mode !== 'mock_calendar'
    ) {
      throw new Error(`Unexpected /health response: ${JSON.stringify(healthRes.body)}`);
    }

    // 2. Fetch Recorder public key and Engine rules, validating schemas & canonical hashes
    const pubkeyRes = await httpJson(baseUrl, 'GET', '/api/v1/recorder/pubkey');
    assertStatus(pubkeyRes, 200, 'GET /api/v1/recorder/pubkey');
    const recorderPubKey = pubkeyRes.body.recorder_pub_key;

    const rulesRes = await httpJson(baseUrl, 'GET', '/api/v1/engine/rules');
    assertStatus(rulesRes, 200, 'GET /api/v1/engine/rules');
    const rulesByVertical = {};
    for (const rule of rulesRes.body.rules) {
      const schemaRes = validator.validate(rule, 'rule-config.schema.json');
      if (!schemaRes.valid) {
        throw new Error(`RuleConfig schema error: ${schemaRes.errors.join('; ')}`);
      }
      const {
        schema_version: _sv,
        canonicalization: _canon,
        rule_version: _rv,
        created_at: _ca,
        ...params
      } = rule;
      const expectedHash = computeRuleVersion(params);
      if (expectedHash !== rule.rule_version) {
        throw new Error(`Rule hash mismatch for ${rule.vertical}: ${expectedHash} vs ${rule.rule_version}`);
      }
      rulesByVertical[rule.vertical] = rule;
    }

    // 3. Generate deterministic synthetic workload
    const workload = generateWorkload({
      count,
      userCount,
      seed,
      rulesByVertical,
    });

    const batches = [];
    const scenarioExecutions = [];
    const negativeProbes = [];
    let unbatchedSinceLastFlush = 0;

    // 4. Execute every commitment scenario across the integrated HTTP API
    for (let i = 0; i < workload.scenarios.length; i += 1) {
      const scenario = workload.scenarios[i];
      const cmtId = scenario.commitment_id;
      let expectedEventCount = 0;
      const unbatchedReceipts = [];
      let submittedProximityProof = null;
      let terminalScoringStub = null;

      // T0: Create commitment
      const createValidation = validator.validate(
        scenario.create_payload,
        'commitment.schema.json',
        'CommitmentCreateRequest'
      );
      if (!createValidation.valid) {
        throw new Error(
          `Generated CommitmentCreateRequest invalid for ${cmtId}: ${createValidation.errors.join('; ')}`
        );
      }

      const t0Res = await httpJson(
        baseUrl,
        'POST',
        '/api/v1/resolver/commitments',
        scenario.create_payload,
        SIM_CLIENT_KEY
      );
      assertStatus(t0Res, 201, `T0 create ${cmtId}`);
      expectedEventCount += 1;
      unbatchedReceipts.push(t0Res.body.receipts);

      if (scenario.scenario_type === 'CANCELLED_PRE_ARRIVAL') {
        // T2: Cancel before anchor drop
        const t2Res = await httpJson(
          baseUrl,
          'POST',
          `/api/v1/resolver/commitments/${cmtId}/cancel`,
          scenario.cancel_plan,
          SIM_CLIENT_KEY
        );
        assertStatus(t2Res, 200, `T2 cancel ${cmtId}`);
        expectedEventCount += 1;
        unbatchedReceipts.push(t2Res.body.receipts);
        terminalScoringStub = t2Res.body.scoring_stub;
      } else if (scenario.scenario_type === 'EXPIRED') {
        // T3: Expire after arrival window
        const t3Res = await httpJson(
          baseUrl,
          'POST',
          `/api/v1/resolver/commitments/${cmtId}/resolve`,
          scenario.resolve_plan,
          SIM_CLIENT_KEY
        );
        assertStatus(t3Res, 200, `T3 expire ${cmtId}`);
        expectedEventCount += 1;
        unbatchedReceipts.push(t3Res.body.receipts);
        terminalScoringStub = t3Res.body.scoring_stub;
      } else {
        // T1: Drop first-arrival anchor pin
        const t1Res = await httpJson(
          baseUrl,
          'POST',
          `/api/v1/resolver/commitments/${cmtId}/anchor`,
          {
            party_id: scenario.first_arrival_party_id,
            anchor_pin: scenario.anchor_pin,
            evaluated_at: scenario.anchor_dropped_at,
          },
          SIM_CLIENT_KEY
        );
        assertStatus(t1Res, 200, `T1 anchor ${cmtId}`);
        expectedEventCount += 1;
        unbatchedReceipts.push(t1Res.body.receipts);

        const qrNonce = t1Res.body.commitment.ephemeral_qr_nonce;
        const bleChallenge = t1Res.body.ble_challenge;

        // Optional negative probe: cancel after anchor drop must return 409 and emit 0 events
        if (i < 3) {
          const invalidCancel = await httpJson(
            baseUrl,
            'POST',
            `/api/v1/resolver/commitments/${cmtId}/cancel`,
            {
              party_id: scenario.second_party_id,
              reason: 'late_cancel_probe',
              evaluated_at: scenario.anchor_dropped_at,
            },
            SIM_CLIENT_KEY
          );
          negativeProbes.push({
            name: `cancel_in_anchor_dropped_${cmtId}`,
            passed:
              invalidCancel.status === 409 &&
              invalidCancel.body?.error_code === 'INVALID_STATE_TRANSITION',
            reason: `status=${invalidCancel.status}, code=${invalidCancel.body?.error_code}`,
          });
        }

        // Optional negative probe: proximity proof outside threshold -> 422 PROXIMITY_THRESHOLD_EXCEEDED
        if (scenario.probe_rejected_proximity) {
          const rejectPayload = {
            schema_version: '1.0.0',
            commitment_id: cmtId,
            party_id: scenario.second_party_id,
            proof_method: 'ble_qr',
            anchor_pin: scenario.anchor_pin,
            verifier_pin: scenario.probe_rejected_proximity.verifier_pin,
            ble_handshake_token: bleChallenge,
            qr_nonce: qrNonce,
            wifi_ip_match: null,
            evaluated_at: scenario.probe_rejected_proximity.evaluated_at,
          };
          const probeRes = await httpJson(
            baseUrl,
            'POST',
            `/api/v1/resolver/commitments/${cmtId}/proximity-proof`,
            rejectPayload,
            SIM_CLIENT_KEY
          );
          negativeProbes.push({
            name: `proximity_exceeded_422_${cmtId}`,
            passed:
              probeRes.status === 422 &&
              probeRes.body?.error_code === 'PROXIMITY_THRESHOLD_EXCEEDED',
            reason: `status=${probeRes.status}, code=${probeRes.body?.error_code}`,
          });
        }

        // T4: Proximity verification (for COMPLETED paths)
        if (scenario.proximity_proof_plan) {
          const ppPlan = scenario.proximity_proof_plan;
          submittedProximityProof = {
            schema_version: '1.0.0',
            commitment_id: cmtId,
            party_id: scenario.second_party_id,
            proof_method: ppPlan.proof_method,
            anchor_pin: scenario.anchor_pin,
            verifier_pin: ppPlan.verifier_pin,
            ble_handshake_token: ppPlan.proof_method === 'ble_qr' ? bleChallenge : null,
            qr_nonce: qrNonce,
            wifi_ip_match: ppPlan.wifi_ip_match,
            evaluated_at: ppPlan.evaluated_at,
          };

          const t4Res = await httpJson(
            baseUrl,
            'POST',
            `/api/v1/resolver/commitments/${cmtId}/proximity-proof`,
            submittedProximityProof,
            SIM_CLIENT_KEY
          );
          assertStatus(t4Res, 200, `T4 proximity-proof ${cmtId}`);
          expectedEventCount += 1;
          unbatchedReceipts.push(t4Res.body.receipts);
        }

        // T5 / T6 / T7 / T8 / T9: Resolve to terminal outcome
        const resolveRes = await httpJson(
          baseUrl,
          'POST',
          `/api/v1/resolver/commitments/${cmtId}/resolve`,
          scenario.resolve_plan,
          SIM_CLIENT_KEY
        );
        assertStatus(resolveRes, 200, `Resolve (${scenario.scenario_type}) ${cmtId}`);
        expectedEventCount += 1;
        unbatchedReceipts.push(resolveRes.body.receipts);
        terminalScoringStub = resolveRes.body.scoring_stub;
      }

      // Negative probe on terminal state (first 5 commitments): any write must return 409
      if (i < 5) {
        const terminalProbe = await httpJson(
          baseUrl,
          'POST',
          `/api/v1/resolver/commitments/${cmtId}/resolve`,
          {
            actor_id: scenario.first_arrival_party_id,
            resolution_action: 'complete',
            evaluated_at: scenario.window_end,
          },
          SIM_CLIENT_KEY
        );
        negativeProbes.push({
          name: `terminal_state_absorbing_${cmtId}`,
          passed:
            terminalProbe.status === 409 &&
            terminalProbe.body?.error_code === 'INVALID_STATE_TRANSITION',
          reason: `status=${terminalProbe.status}, code=${terminalProbe.body?.error_code}`,
        });
      }

      // Verify unbatched synchronous dual-party receipts immediately
      for (const unbatched of unbatchedReceipts) {
        const immediateCheck = verifyReceiptBundle(unbatched, {
          expectedRecorderPubKey: recorderPubKey,
          requireBatched: false,
        });
        if (!immediateCheck.valid) {
          throw new Error(
            `Immediate unbatched receipt check failed for ${unbatched.event_id}: ${immediateCheck.errors.join('; ')}`
          );
        }
      }

      scenarioExecutions.push({
        scenario,
        expectedEventCount,
        submittedProximityProof,
        terminalScoringStub,
      });
      unbatchedSinceLastFlush += expectedEventCount;

      if (unbatchedSinceLastFlush >= batchEvery) {
        const batchRes = await httpJson(
          baseUrl,
          'POST',
          '/api/v1/recorder/batches/run',
          { mode: 'mock_calendar' },
          SIM_ADMIN_KEY
        );
        assertStatus(batchRes, 200, 'POST /api/v1/recorder/batches/run');
        if (batchRes.body.status === 'batched') {
          batches.push(batchRes.body);
        }
        unbatchedSinceLastFlush = 0;
      }
    }

    // 5. Final Merkle batch flush + empty_noop check
    const finalBatchRes = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/recorder/batches/run',
      { mode: 'mock_calendar' },
      SIM_ADMIN_KEY
    );
    assertStatus(finalBatchRes, 200, 'Final POST /api/v1/recorder/batches/run');
    if (finalBatchRes.body.status === 'batched') {
      batches.push(finalBatchRes.body);
    }

    const noopBatchRes = await httpJson(
      baseUrl,
      'POST',
      '/api/v1/recorder/batches/run',
      { mode: 'mock_calendar' },
      SIM_ADMIN_KEY
    );
    assertStatus(noopBatchRes, 200, 'Noop POST /api/v1/recorder/batches/run');
    if (noopBatchRes.body.status !== 'empty_noop') {
      throw new Error(`Expected empty_noop after flush, got ${noopBatchRes.body.status}`);
    }

    // Fetch canonical batch summaries via GET /api/v1/recorder/batches/{batch_id}
    const verifiedBatches = [];
    for (const batch of batches) {
      const getBatchRes = await httpJson(
        baseUrl,
        'GET',
        `/api/v1/recorder/batches/${batch.batch_id}`,
        undefined,
        SIM_CLIENT_KEY
      );
      assertStatus(getBatchRes, 200, `GET /api/v1/recorder/batches/${batch.batch_id}`);
      verifiedBatches.push(getBatchRes.body);
    }

    // 6. Retrieve full routed commitment envelopes, batched receipts, and HTTP verification
    const records = [];
    const allEvents = [];

    for (const exec of scenarioExecutions) {
      const cmtId = exec.scenario.commitment_id;
      const routeRes = await httpJson(
        baseUrl,
        'GET',
        `/api/v1/router/commitments/${cmtId}/route`,
        undefined,
        SIM_CLIENT_KEY
      );
      assertStatus(routeRes, 200, `GET /api/v1/router/commitments/${cmtId}/route`);

      const { commitment, events, scoring_stub: routedStub } = routeRes.body;
      const batchedReceipts = [];
      const httpVerifications = [];

      for (const ev of events) {
        allEvents.push(ev);
        const rcptRes = await httpJson(
          baseUrl,
          'GET',
          `/api/v1/recorder/events/${ev.event_id}/receipts`,
          undefined,
          SIM_CLIENT_KEY
        );
        assertStatus(rcptRes, 200, `GET /api/v1/recorder/events/${ev.event_id}/receipts`);
        batchedReceipts.push(rcptRes.body);

        if (verifyViaHttp) {
          const verifyRes = await httpJson(
            baseUrl,
            'POST',
            '/api/v1/recorder/verify?require_batched=true',
            rcptRes.body,
            SIM_CLIENT_KEY
          );
          assertStatus(verifyRes, 200, `POST /api/v1/recorder/verify (${ev.event_id})`);
          httpVerifications.push(verifyRes.body);
        }
      }

      const merkleRoots = Array.from(
        new Set(
          batchedReceipts
            .map((r) => r.merkle_proof && r.merkle_proof.merkle_root)
            .filter(Boolean)
        )
      );

      records.push({
        schema_version: '1.0.0',
        sim_seed: seed,
        scenario_type: exec.scenario.scenario_type,
        expected_terminal_state: exec.scenario.expected_terminal_state,
        expected_event_count: exec.expectedEventCount,
        commitment,
        rule_version: commitment.rule_version,
        proximity_proof: exec.submittedProximityProof,
        fsm_outcome: {
          state: commitment.state,
          vertical_outcome: commitment.vertical_outcome,
          first_arrival_party_id: commitment.first_arrival_party_id,
          transition_sequence: events.map((e) => e.event_type),
        },
        events,
        merkle_roots: merkleRoots,
        receipts: batchedReceipts,
        http_verifications: httpVerifications,
        scoring_stub: routedStub || exec.terminalScoringStub,
      });
    }

    // 7. Verify Router party commitment index across all synthetic users
    let actualPartyCommitmentEntries = 0;
    for (const user of workload.users) {
      const partyRes = await httpJson(
        baseUrl,
        'GET',
        `/api/v1/router/parties/${user.party_id}/commitments`,
        undefined,
        SIM_CLIENT_KEY
      );
      assertStatus(partyRes, 200, `GET /api/v1/router/parties/${user.party_id}/commitments`);
      if (partyRes.body.scoring_status !== 'unimplemented_stub') {
        throw new Error(`Unexpected Router scoring_status: ${partyRes.body.scoring_status}`);
      }
      actualPartyCommitmentEntries += partyRes.body.total_commitments;
    }

    // 8. Run end-to-end invariant verifier
    const invariantReport = verifyAllInvariants({
      records,
      allEvents,
      batches: verifiedBatches,
      otsDir,
      recorderPubKey,
      validator,
      negativeProbes,
      partyRoutingCounts: {
        expected: records.length * 2,
        actual: actualPartyCommitmentEntries,
      },
    });

    // Aggregate breakdown metrics for reporting
    const verticalCounts = {};
    const outcomeCounts = {};
    const scenarioCounts = {};
    let equipmentReturnTrips = 0;

    for (const rec of records) {
      const v = rec.commitment.vertical;
      verticalCounts[v] = (verticalCounts[v] || 0) + 1;
      outcomeCounts[rec.commitment.state] = (outcomeCounts[rec.commitment.state] || 0) + 1;
      scenarioCounts[rec.scenario_type] = (scenarioCounts[rec.scenario_type] || 0) + 1;
      if (rec.commitment.metadata && rec.commitment.metadata.parent_commitment_id) {
        equipmentReturnTrips += 1;
      }
    }

    return {
      seed,
      userCount: workload.users.length,
      commitmentCount: records.length,
      eventCount: allEvents.length,
      batchCount: verifiedBatches.length,
      recorderPubKey,
      verticalCounts,
      outcomeCounts,
      scenarioCounts,
      equipmentReturnTrips,
      records,
      events: allEvents,
      batches: verifiedBatches,
      negativeProbes,
      invariantReport,
    };
  } finally {
    if (running) {
      await running.close();
    }
    if (ownedTempDir && !options.keepRuntimeDir) {
      fs.rmSync(runtimeDir, { recursive: true, force: true });
    }
  }
}

module.exports = {
  runSimulation,
};
