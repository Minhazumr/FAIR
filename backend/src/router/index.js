'use strict';

const { BadRequestError } = require('../common/errors');
const {
  VERTICALS,
  COMMITMENT_STATES,
  TERMINAL_STATES,
  PATTERNS,
} = require('../common/validation');
const { rowToCommitmentRecord, sanitizeCommitmentRecord } = require('../resolver');
const { evaluateScoringStub } = require('../../scoring');

class RouterService {
  /**
   * @param {import('node:sqlite').DatabaseSync} db
   * @param {import('../resolver').ResolverService} resolver
   * @param {object} recorderClient
   */
  constructor(db, resolver, recorderClient) {
    this.db = db;
    this.resolver = resolver;
    this.recorderClient = recorderClient;
  }

  /**
   * Query commitment history for a SIM+device anchor ID (no KYC storage).
   * @param {string} partyId
   * @param {{ vertical?: string, state?: string }} [filters]
   */
  getPartyCommitments(partyId, filters = {}) {
    if (typeof partyId !== 'string' || !PATTERNS.party_id.test(partyId)) {
      throw new BadRequestError('INVALID_FIELD', 'Invalid party_id');
    }

    const conditions = ['(party_a_id = ? OR party_b_id = ?)'];
    const params = [partyId, partyId];

    if (filters.vertical !== undefined && filters.vertical !== '') {
      if (!VERTICALS.includes(filters.vertical)) {
        throw new BadRequestError(
          'INVALID_VERTICAL',
          `vertical must be one of: ${VERTICALS.join(', ')}`
        );
      }
      conditions.push('vertical = ?');
      params.push(filters.vertical);
    }

    if (filters.state !== undefined && filters.state !== '') {
      if (!COMMITMENT_STATES.includes(filters.state)) {
        throw new BadRequestError(
          'INVALID_STATE',
          `state must be one of: ${COMMITMENT_STATES.join(', ')}`
        );
      }
      conditions.push('state = ?');
      params.push(filters.state);
    }

    const sql = `
      SELECT * FROM commitments
      WHERE ${conditions.join(' AND ')}
      ORDER BY created_at DESC, commitment_id ASC
    `;
    const rows = this.db.prepare(sql).all(...params);
    const commitments = rows.map((row) => sanitizeCommitmentRecord(rowToCommitmentRecord(row)));

    return {
      party_id: partyId,
      total_commitments: commitments.length,
      commitments,
      scoring_status: 'unimplemented_stub',
    };
  }

  /**
   * Inter-app routing envelope for commitment state, pinned rule_version,
   * Recorder events, and empty scoring stub output.
   * @param {string} commitmentId
   */
  async routeCommitment(commitmentId) {
    const commitment = this.resolver.getCommitment(commitmentId);
    const events = await this.recorderClient.listCommitmentEvents(commitmentId);

    const scoringStub = TERMINAL_STATES.has(commitment.state)
      ? evaluateScoringStub({
          schema_version: '1.0.0',
          commitment_id: commitment.commitment_id,
          party_id: commitment.party_a_id,
          vertical: commitment.vertical,
          terminal_state: commitment.state,
          rule_version: commitment.rule_version,
          occurred_at: commitment.resolved_at || commitment.updated_at,
        })
      : null;

    return {
      commitment,
      events,
      scoring_stub: scoringStub,
    };
  }
}

module.exports = {
  RouterService,
};
