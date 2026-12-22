'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  SCENARIO_TYPES,
  TERMINAL_STATE_BY_SCENARIO,
  generateWorkload,
} = require('../src/generator');
const { haversineMeters } = require('../src/geo');
const { SchemaValidator } = require('../src/schema-validator');

describe('Synthetic User & Commitment Generator', () => {
  it('is 100% deterministic for a fixed PRNG seed', () => {
    const a = generateWorkload({ count: 50, seed: 4242 });
    const b = generateWorkload({ count: 50, seed: 4242 });
    assert.deepEqual(a, b);
  });

  it('covers all Phase 1 verticals with low-frequency textbook exchange and higher-frequency loans/tutoring', () => {
    const workload = generateWorkload({ count: 540, seed: 20261210 });
    assert.equal(workload.scenarios.length, 540);
    assert.equal(workload.users.length, 40);

    const byVertical = { textbook_exchange: 0, equipment_loan: 0, tutor_booking: 0 };
    let returnTrips = 0;
    for (const s of workload.scenarios) {
      byVertical[s.vertical] += 1;
      if (s.create_payload.metadata?.parent_commitment_id) {
        returnTrips += 1;
      }
    }

    assert.ok(byVertical.textbook_exchange > 0);
    assert.ok(byVertical.equipment_loan > byVertical.textbook_exchange);
    assert.ok(byVertical.tutor_booking > byVertical.textbook_exchange);
    assert.ok(returnTrips > 0, 'Expected equipment loan return trips referencing parent_commitment_id');
  });

  it('covers all 10 FSM scenarios, all 7 terminal states, and accurate zone coordinates', () => {
    const validator = new SchemaValidator();
    const workload = generateWorkload({ count: 120, seed: 777 });

    const seenScenarios = new Set();
    const seenTerminalStates = new Set();

    for (const s of workload.scenarios) {
      seenScenarios.add(s.scenario_type);
      seenTerminalStates.add(s.expected_terminal_state);
      assert.equal(s.expected_terminal_state, TERMINAL_STATE_BY_SCENARIO[s.scenario_type]);

      const reqCheck = validator.validate(
        s.create_payload,
        'commitment.schema.json',
        'CommitmentCreateRequest'
      );
      assert.equal(reqCheck.valid, true, reqCheck.errors.join('; '));

      if (s.proximity_proof_plan) {
        const d = haversineMeters(s.anchor_pin, s.proximity_proof_plan.verifier_pin);
        assert.ok(d <= 50, `Verified pin distance ${d}m must be <= 50m`);
      }
      if (s.scenario_type === 'NO_SHOW_ZONE_B_NEAR_MISS') {
        const d = haversineMeters(s.anchor_pin, s.resolve_plan.second_party_pin);
        assert.ok(d > 50 && d <= 1000, `Zone B distance ${d}m must be in (50, 1000]`);
      }
      if (s.scenario_type === 'NO_SHOW_ZONE_A_FAR') {
        const d = haversineMeters(s.anchor_pin, s.resolve_plan.second_party_pin);
        assert.ok(d > 1000, `Zone A far distance ${d}m must be > 1000m`);
      }
    }

    for (const st of SCENARIO_TYPES) {
      assert.ok(seenScenarios.has(st), `Missing scenario type ${st}`);
    }
    assert.equal(seenTerminalStates.size, 7);
  });
});
