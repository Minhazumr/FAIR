'use strict';

/**
 * FAIR Protocol — Empty Scoring Module Stub.
 *
 * Intentionally contains ZERO scoring formulas, ZERO point arithmetic,
 * ZERO decay curves, ZERO pairwise caps, and ZERO reputation tier logic.
 * Returns null-delta placeholders per docs/schemas/scoring-stub.schema.json.
 *
 * @param {{
 *   schema_version?: string,
 *   commitment_id: string,
 *   party_id: string,
 *   vertical?: string,
 *   terminal_state?: string,
 *   rule_version?: string,
 *   occurred_at?: string,
 *   evaluated_at?: string
 * }} input
 * @returns {{
 *   schema_version: "1.0.0",
 *   commitment_id: string,
 *   party_id: string,
 *   activity_points_delta: null,
 *   fairness_points_delta: null,
 *   status: "unimplemented_stub",
 *   evaluated_at: string
 * }}
 */
function evaluateScoringStub(input) {
  if (!input || typeof input !== 'object') {
    throw new TypeError('ScoringInput object is required');
  }
  if (typeof input.commitment_id !== 'string' || typeof input.party_id !== 'string') {
    throw new TypeError('ScoringInput requires string commitment_id and party_id');
  }

  return {
    schema_version: '1.0.0',
    commitment_id: input.commitment_id,
    party_id: input.party_id,
    activity_points_delta: null,
    fairness_points_delta: null,
    status: 'unimplemented_stub',
    evaluated_at: input.evaluated_at || input.occurred_at || new Date().toISOString(),
  };
}

module.exports = {
  evaluateScoringStub,
};
