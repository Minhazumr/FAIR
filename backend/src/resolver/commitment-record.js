'use strict';

// Commitment record mapping + time helpers, split from resolver/index.js
// (400-line cap). Behavior unchanged.

function addSecondsIso(isoStr, seconds) {
  return new Date(Date.parse(isoStr) + seconds * 1000).toISOString();
}

function maxIso(isoA, isoB) {
  return Date.parse(isoA) >= Date.parse(isoB) ? isoA : isoB;
}

function getCommitmentClockFloorIso(commitment) {
  const candidates = [
    commitment.created_at,
    commitment.updated_at,
    commitment.anchor_dropped_at,
    commitment.proximity_verified_at,
    commitment.resolved_at,
  ];
  let bestIso = null;
  let bestMs = -Infinity;
  for (const ts of candidates) {
    if (!ts) continue;
    const ms = Date.parse(ts);
    if (Number.isFinite(ms) && ms > bestMs) {
      bestMs = ms;
      bestIso = ts;
    }
  }
  return bestIso;
}

function rowToCommitmentRecord(row) {
  const record = {
    schema_version: row.schema_version,
    commitment_id: row.commitment_id,
    party_a_id: row.party_a_id,
    party_b_id: row.party_b_id,
    party_a_pub_key: row.party_a_pub_key,
    party_b_pub_key: row.party_b_pub_key,
    vertical: row.vertical,
    rule_id: row.rule_id,
    rule_version_tag: row.rule_version_tag,
    rule_version: row.rule_version,
    rule_snapshot: JSON.parse(row.rule_snapshot_json),
    state: row.state,
    vertical_outcome: row.vertical_outcome,
    first_arrival_party_id: row.first_arrival_party_id,
    anchor_pin: row.anchor_pin_json ? JSON.parse(row.anchor_pin_json) : null,
    ephemeral_qr_nonce: row.ephemeral_qr_nonce,
    scheduled_at: row.scheduled_at,
    expires_at: row.expires_at,
    anchor_dropped_at: row.anchor_dropped_at,
    presence_deadline_at: row.presence_deadline_at,
    proximity_verified_at: row.proximity_verified_at,
    resolved_at: row.resolved_at,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };

  if (row.meeting_point_hint_json !== null && row.meeting_point_hint_json !== undefined) {
    record.meeting_point_hint = JSON.parse(row.meeting_point_hint_json);
  }
  if (row.metadata_json !== null && row.metadata_json !== undefined) {
    record.metadata = JSON.parse(row.metadata_json);
  }

  return record;
}

function sanitizeCommitmentRecord(record) {
  return {
    ...record,
    ephemeral_qr_nonce: null,
  };
}

module.exports = {
  addSecondsIso,
  maxIso,
  getCommitmentClockFloorIso,
  rowToCommitmentRecord,
  sanitizeCommitmentRecord,
};
