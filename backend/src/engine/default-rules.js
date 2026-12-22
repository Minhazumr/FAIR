'use strict';

/**
 * Default Phase 1 Engine rule parameters matching
 * docs/schemas/examples/canonical-rule-vectors.json.
 */
const DEFAULT_PHASE1_RULES = Object.freeze([
  {
    rule_id: 'rule_textbook_exchange',
    vertical: 'textbook_exchange',
    rule_version_tag: '1.0.0',
    proximity_threshold_meters: 50,
    zone_a_min_meters: 1000,
    presence_timer_seconds: 300,
    arrival_window_seconds: 900,
  },
  {
    rule_id: 'rule_equipment_loan',
    vertical: 'equipment_loan',
    rule_version_tag: '1.0.0',
    proximity_threshold_meters: 50,
    zone_a_min_meters: 1000,
    presence_timer_seconds: 300,
    arrival_window_seconds: 900,
  },
  {
    rule_id: 'rule_tutor_booking',
    vertical: 'tutor_booking',
    rule_version_tag: '1.0.0',
    proximity_threshold_meters: 50,
    zone_a_min_meters: 1000,
    presence_timer_seconds: 600,
    arrival_window_seconds: 600,
  },
]);

module.exports = {
  DEFAULT_PHASE1_RULES,
};
