'use strict';

const { SeededRng } = require('./prng');
const { CAMPUS_MEETING_SPOTS, offsetCoordinates } = require('./geo');

const VERTICAL_WEIGHTS = Object.freeze([
  { value: 'textbook_exchange', weight: 0.15 }, // Low-frequency peer-to-peer textbook handover
  { value: 'equipment_loan', weight: 0.425 },   // Higher-frequency lab/campus equipment loan
  { value: 'tutor_booking', weight: 0.425 },    // Higher-frequency peer tutoring session
]);

const SCENARIO_TYPES = Object.freeze([
  'COMPLETED_BLE_QR',
  'COMPLETED_WIFI_FALLBACK',
  'NO_SHOW_ZONE_A_ABSENT',
  'NO_SHOW_ZONE_A_FAR',
  'NO_SHOW_ZONE_B_NEAR_MISS',
  'PRESENCE_TIMER_EXPIRED',
  'ABANDONED_EARLY_ACTION',
  'ABANDONED_EARLY_DRIFT',
  'CANCELLED_PRE_ARRIVAL',
  'EXPIRED',
]);

const SCENARIO_WEIGHTS = Object.freeze([
  { value: 'COMPLETED_BLE_QR', weight: 0.50 },
  { value: 'COMPLETED_WIFI_FALLBACK', weight: 0.06 },
  { value: 'NO_SHOW_ZONE_A_ABSENT', weight: 0.07 },
  { value: 'NO_SHOW_ZONE_A_FAR', weight: 0.06 },
  { value: 'NO_SHOW_ZONE_B_NEAR_MISS', weight: 0.09 },
  { value: 'PRESENCE_TIMER_EXPIRED', weight: 0.06 },
  { value: 'ABANDONED_EARLY_ACTION', weight: 0.04 },
  { value: 'ABANDONED_EARLY_DRIFT', weight: 0.04 },
  { value: 'CANCELLED_PRE_ARRIVAL', weight: 0.05 },
  { value: 'EXPIRED', weight: 0.03 },
]);

const VERTICAL_DEFAULTS = Object.freeze({
  textbook_exchange: {
    rule_id: 'rule_textbook_exchange',
    rule_version_tag: '1.0.0',
    proximity_threshold_meters: 50,
    zone_a_min_meters: 1000,
    presence_timer_seconds: 300,
    arrival_window_seconds: 900,
    expected_outcome: 'TEXTBOOK_EXCHANGED',
  },
  equipment_loan: {
    rule_id: 'rule_equipment_loan',
    rule_version_tag: '1.0.0',
    proximity_threshold_meters: 50,
    zone_a_min_meters: 1000,
    presence_timer_seconds: 300,
    arrival_window_seconds: 900,
    expected_outcome: 'EQUIPMENT_LOAN_FULFILLED',
  },
  tutor_booking: {
    rule_id: 'rule_tutor_booking',
    rule_version_tag: '1.0.0',
    proximity_threshold_meters: 50,
    zone_a_min_meters: 1000,
    presence_timer_seconds: 600,
    arrival_window_seconds: 600,
    expected_outcome: 'TUTOR_SESSION_COMPLETED',
  },
});

const TERMINAL_STATE_BY_SCENARIO = Object.freeze({
  COMPLETED_BLE_QR: 'COMPLETED',
  COMPLETED_WIFI_FALLBACK: 'COMPLETED',
  NO_SHOW_ZONE_A_ABSENT: 'NO_SHOW_ZONE_A',
  NO_SHOW_ZONE_A_FAR: 'NO_SHOW_ZONE_A',
  NO_SHOW_ZONE_B_NEAR_MISS: 'NO_SHOW_ZONE_B_SAFETY_TAX',
  PRESENCE_TIMER_EXPIRED: 'PRESENCE_TIMER_EXPIRED',
  ABANDONED_EARLY_ACTION: 'ABANDONED_EARLY',
  ABANDONED_EARLY_DRIFT: 'ABANDONED_EARLY',
  CANCELLED_PRE_ARRIVAL: 'CANCELLED_PRE_ARRIVAL',
  EXPIRED: 'EXPIRED',
});

function addIsoSeconds(baseIso, offsetSeconds) {
  return new Date(Date.parse(baseIso) + offsetSeconds * 1000).toISOString();
}

/**
 * Generate synthetic SIM+device-anchored users (zero KYC PII).
 * @param {{ userCount?: number, seed?: number }} [options]
 */
function generateSyntheticUsers(options = {}) {
  const userCount = options.userCount ?? 40;
  const rng = options.rng || new SeededRng(options.seed ?? 20261210);
  const users = [];
  for (let i = 1; i <= userCount; i += 1) {
    const num = String(i).padStart(4, '0');
    const deviceSuffix = rng.hex(4);
    users.push({
      party_id: `simdev_u${num}_${deviceSuffix}`,
      pub_key: rng.hex(32),
      campus_home: rng.pick(CAMPUS_MEETING_SPOTS).label,
    });
  }
  return users;
}

/**
 * Build a deterministic simulation workload covering all 3 Phase 1 verticals
 * and all FSM transition paths / terminal states.
 * @param {{
 *   count?: number,
 *   userCount?: number,
 *   seed?: number,
 *   startIso?: string,
 *   rulesByVertical?: Record<string, object>
 * }} [options]
 */
function generateWorkload(options = {}) {
  const count = options.count ?? 540;
  const seed = options.seed ?? 20261210;
  const startIso = options.startIso ?? '2026-12-01T08:00:00.000Z';
  const rng = new SeededRng(seed);
  const users = generateSyntheticUsers({ userCount: options.userCount ?? 40, rng });
  const rulesByVertical = options.rulesByVertical || VERTICAL_DEFAULTS;

  const scenarios = [];
  const completedEquipmentLoans = [];

  for (let idx = 0; idx < count; idx += 1) {
    // Guarantee every scenario type and every vertical appears in the first N items
    const scenarioType =
      idx < SCENARIO_TYPES.length
        ? SCENARIO_TYPES[idx]
        : rng.weightedPick(SCENARIO_WEIGHTS);

    const verticalList = Object.keys(VERTICAL_DEFAULTS);
    const vertical =
      idx < SCENARIO_TYPES.length
        ? verticalList[idx % verticalList.length]
        : rng.weightedPick(VERTICAL_WEIGHTS);

    const rule = rulesByVertical[vertical] || VERTICAL_DEFAULTS[vertical];
    const proximityThreshold = rule.proximity_threshold_meters;
    const zoneAMin = rule.zone_a_min_meters;
    const presenceTimer = rule.presence_timer_seconds;
    const arrivalWindow = rule.arrival_window_seconds;

    // Pick two distinct synthetic users
    const partyA = rng.pick(users);
    let partyB = rng.pick(users);
    while (partyB.party_id === partyA.party_id) {
      partyB = rng.pick(users);
    }

    // Alternate who arrives first to drop the anchor pin
    const firstArrivalIsA = idx < SCENARIO_TYPES.length ? idx % 2 === 0 : rng.next() < 0.5;
    const firstArrival = firstArrivalIsA ? partyA : partyB;
    const secondParty = firstArrivalIsA ? partyB : partyA;

    // Schedule spaced over simulated campus days (low-freq textbook, high-freq loans/tutoring)
    const spacingMinutes = vertical === 'textbook_exchange' ? 95 : 35;
    const scheduledAt = addIsoSeconds(startIso, idx * spacingMinutes * 60 + rng.int(0, 15) * 60);
    const expiresAt = addIsoSeconds(scheduledAt, arrivalWindow);
    const spot = rng.pick(CAMPUS_MEETING_SPOTS);

    // Anchor pin within 0..18m of meeting_point_hint
    const anchorOffsetMeters = rng.float(0, 18);
    const anchorCoord = offsetCoordinates(spot, anchorOffsetMeters, rng.float(0, Math.PI * 2));
    const anchorOffsetSec = rng.int(30, Math.min(300, arrivalWindow - 60));
    const anchorDroppedAt = addIsoSeconds(scheduledAt, anchorOffsetSec);
    const presenceDeadlineAt = addIsoSeconds(anchorDroppedAt, presenceTimer);
    const windowEnd =
      Date.parse(expiresAt) >= Date.parse(presenceDeadlineAt) ? expiresAt : presenceDeadlineAt;

    const commitmentId = `cmt_sim_${String(idx + 1).padStart(4, '0')}_${rng.hex(3)}`;

    // Link ~25% of equipment loans to a previously completed handover as return trips
    let parentCommitmentId = null;
    if (
      vertical === 'equipment_loan' &&
      completedEquipmentLoans.length > 0 &&
      rng.next() < 0.25
    ) {
      parentCommitmentId = rng.pick(completedEquipmentLoans);
    }

    const metadata = {
      sim_seed: seed,
      sim_scenario: scenarioType,
      trip_kind: parentCommitmentId ? 'equipment_return' : 'primary',
    };
    if (parentCommitmentId) {
      metadata.parent_commitment_id = parentCommitmentId;
    }

    const createPayload = {
      commitment_id: commitmentId,
      party_a_id: partyA.party_id,
      party_b_id: partyB.party_id,
      party_a_pub_key: partyA.pub_key,
      party_b_pub_key: partyB.pub_key,
      vertical,
      rule_id: rule.rule_id,
      rule_version_tag: rule.rule_version_tag,
      scheduled_at: scheduledAt,
      meeting_point_hint: {
        lat: spot.lat,
        lon: spot.lon,
        label: spot.label,
      },
      metadata,
    };
    if (rule.rule_version) {
      createPayload.expected_rule_version = rule.rule_version;
    }

    const anchorPin = {
      lat: anchorCoord.lat,
      lon: anchorCoord.lon,
      timestamp: anchorDroppedAt,
      accuracy_meters: Number(rng.float(3.0, Math.min(18.0, proximityThreshold * 0.5)).toFixed(2)),
    };

    const scenario = {
      index: idx + 1,
      commitment_id: commitmentId,
      vertical,
      scenario_type: scenarioType,
      expected_terminal_state: TERMINAL_STATE_BY_SCENARIO[scenarioType],
      expected_vertical_outcome:
        TERMINAL_STATE_BY_SCENARIO[scenarioType] === 'COMPLETED'
          ? VERTICAL_DEFAULTS[vertical].expected_outcome
          : null,
      create_payload: createPayload,
      first_arrival_party_id: firstArrival.party_id,
      second_party_id: secondParty.party_id,
      scheduled_at: scheduledAt,
      expires_at: expiresAt,
      anchor_dropped_at: anchorDroppedAt,
      presence_deadline_at: presenceDeadlineAt,
      window_end: windowEnd,
      anchor_pin: anchorPin,
      proximity_proof_plan: null,
      cancel_plan: null,
      resolve_plan: null,
      probe_rejected_proximity: null,
    };

    if (scenarioType === 'COMPLETED_BLE_QR' || scenarioType === 'COMPLETED_WIFI_FALLBACK') {
      const verifyOffsetSec = rng.int(15, Math.min(240, presenceTimer - 10));
      const verifiedAt = addIsoSeconds(anchorDroppedAt, verifyOffsetSec);
      const dist = rng.float(2, Math.max(5, proximityThreshold - 6));
      const verifierCoord = offsetCoordinates(anchorPin, dist, rng.float(0, Math.PI * 2));
      const isWifi = scenarioType === 'COMPLETED_WIFI_FALLBACK';
      const subnetOctet = rng.int(1, 200);

      scenario.proximity_proof_plan = {
        proof_method: isWifi ? 'wifi_fallback' : 'ble_qr',
        evaluated_at: verifiedAt,
        verifier_pin: {
          lat: verifierCoord.lat,
          lon: verifierCoord.lon,
          timestamp: verifiedAt,
          accuracy_meters: Number(rng.float(3.0, Math.min(20.0, proximityThreshold * 0.5)).toFixed(2)),
        },
        wifi_ip_match: isWifi
          ? {
              party_a_ip: `192.168.${subnetOctet}.10`,
              party_b_ip: `192.168.${subnetOctet}.42`,
              subnet_cidr: `192.168.${subnetOctet}.0/24`,
            }
          : null,
      };
      scenario.resolve_plan = {
        actor_id: firstArrival.party_id,
        resolution_action: 'complete',
        first_party_present: true,
        evaluated_at: addIsoSeconds(verifiedAt, rng.int(5, 30)),
      };
      if (vertical === 'equipment_loan' && !parentCommitmentId) {
        completedEquipmentLoans.push(commitmentId);
      }
    } else if (scenarioType === 'NO_SHOW_ZONE_A_ABSENT') {
      const resolveAt = addIsoSeconds(windowEnd, rng.int(10, 120));
      scenario.resolve_plan = {
        actor_id: firstArrival.party_id,
        resolution_action: 'check_timeout',
        first_party_present: true,
        second_party_pin: null,
        evaluated_at: resolveAt,
      };
    } else if (scenarioType === 'NO_SHOW_ZONE_A_FAR') {
      const resolveAt = addIsoSeconds(windowEnd, rng.int(10, 120));
      const farDist = rng.float(zoneAMin + 120, zoneAMin + 2500);
      const farCoord = offsetCoordinates(anchorPin, farDist, rng.float(0, Math.PI * 2));
      scenario.resolve_plan = {
        actor_id: 'system:resolver',
        resolution_action: 'check_timeout',
        first_party_present: true,
        second_party_pin: {
          lat: farCoord.lat,
          lon: farCoord.lon,
          timestamp: resolveAt,
          accuracy_meters: Number(rng.float(5.0, Math.min(25.0, proximityThreshold * 0.5)).toFixed(2)),
        },
        evaluated_at: resolveAt,
      };
    } else if (scenarioType === 'NO_SHOW_ZONE_B_NEAR_MISS') {
      const resolveAt = addIsoSeconds(windowEnd, rng.int(10, 120));
      const nearMissDist = rng.float(proximityThreshold + 40, zoneAMin - 40);
      const nearMissCoord = offsetCoordinates(anchorPin, nearMissDist, rng.float(0, Math.PI * 2));
      const secondPin = {
        lat: nearMissCoord.lat,
        lon: nearMissCoord.lon,
        timestamp: resolveAt,
        accuracy_meters: Number(rng.float(4.0, Math.min(20.0, proximityThreshold * 0.5)).toFixed(2)),
      };
      // On ~30% of Zone B near-misses, probe a 422 PROXIMITY_THRESHOLD_EXCEEDED attempt first
      if (idx < SCENARIO_TYPES.length || rng.next() < 0.3) {
        const probeAt = addIsoSeconds(anchorDroppedAt, Math.min(180, presenceTimer - 30));
        scenario.probe_rejected_proximity = {
          evaluated_at: probeAt,
          verifier_pin: {
            lat: nearMissCoord.lat,
            lon: nearMissCoord.lon,
            timestamp: probeAt,
            accuracy_meters: secondPin.accuracy_meters,
          },
        };
      }
      scenario.resolve_plan = {
        actor_id: firstArrival.party_id,
        resolution_action: 'check_timeout',
        first_party_present: true,
        second_party_pin: secondPin,
        evaluated_at: resolveAt,
      };
    } else if (scenarioType === 'PRESENCE_TIMER_EXPIRED') {
      const resolveAt = addIsoSeconds(presenceDeadlineAt, rng.int(5, 60));
      scenario.resolve_plan = {
        actor_id: rng.next() < 0.5 ? secondParty.party_id : 'system:resolver',
        resolution_action: 'check_timeout',
        first_party_present: false,
        evaluated_at: resolveAt,
      };
    } else if (scenarioType === 'ABANDONED_EARLY_ACTION') {
      const abandonAt = addIsoSeconds(anchorDroppedAt, rng.int(30, presenceTimer - 30));
      scenario.resolve_plan = {
        actor_id: firstArrival.party_id,
        resolution_action: 'abandon_early',
        first_party_present: false,
        evaluated_at: abandonAt,
      };
    } else if (scenarioType === 'ABANDONED_EARLY_DRIFT') {
      const abandonAt = addIsoSeconds(anchorDroppedAt, rng.int(30, presenceTimer - 30));
      const driftDist = rng.float(proximityThreshold + 30, proximityThreshold + 300);
      const driftCoord = offsetCoordinates(anchorPin, driftDist, rng.float(0, Math.PI * 2));
      scenario.resolve_plan = {
        actor_id: 'system:resolver',
        resolution_action: 'check_timeout',
        first_party_present: false,
        first_party_pin: {
          lat: driftCoord.lat,
          lon: driftCoord.lon,
          timestamp: abandonAt,
          accuracy_meters: Number(rng.float(4.0, Math.min(20.0, proximityThreshold * 0.5)).toFixed(2)),
        },
        evaluated_at: abandonAt,
      };
    } else if (scenarioType === 'CANCELLED_PRE_ARRIVAL') {
      const cancelAt = addIsoSeconds(scheduledAt, rng.int(-1800, arrivalWindow - 60));
      const canceller = rng.next() < 0.5 ? partyA.party_id : partyB.party_id;
      scenario.cancel_plan = {
        party_id: canceller,
        reason: rng.pick(['schedule_conflict', 'item_unavailable', 'rescheduled_by_party']),
        evaluated_at: cancelAt,
      };
    } else if (scenarioType === 'EXPIRED') {
      const expireAt = addIsoSeconds(expiresAt, rng.int(15, 300));
      scenario.resolve_plan = {
        actor_id: 'system:resolver',
        resolution_action: 'check_timeout',
        first_party_present: false,
        evaluated_at: expireAt,
      };
    }

    scenarios.push(scenario);
  }

  return {
    seed,
    users,
    scenarios,
  };
}

module.exports = {
  VERTICAL_WEIGHTS,
  VERTICAL_DEFAULTS,
  SCENARIO_TYPES,
  SCENARIO_WEIGHTS,
  TERMINAL_STATE_BY_SCENARIO,
  generateSyntheticUsers,
  generateWorkload,
};
