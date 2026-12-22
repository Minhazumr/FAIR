'use strict';

const { hashCanonicalJson } = require('../common/canonical-json');
const { BadRequestError, ConflictError, ForbiddenError, NotFoundError } = require('../common/errors');
const { VERTICALS, validateRuleParameters } = require('../common/validation');
const { DEFAULT_PHASE1_RULES } = require('./default-rules');

/**
 * Extract the exact RuleParameters subset hashed for rule_version.
 * @param {object} rule
 * @returns {object}
 */
function extractRuleParameters(rule) {
  const params = {
    rule_id: rule.rule_id,
    vertical: rule.vertical,
    rule_version_tag: rule.rule_version_tag,
    proximity_threshold_meters: rule.proximity_threshold_meters,
    zone_a_min_meters: rule.zone_a_min_meters,
    presence_timer_seconds: rule.presence_timer_seconds,
    arrival_window_seconds: rule.arrival_window_seconds,
  };
  if (rule.vertical_params !== undefined && rule.vertical_params !== null) {
    params.vertical_params = rule.vertical_params;
  }
  return params;
}

/**
 * Compute deterministic SHA-256 rule_version over RFC 8785 JCS of RuleParameters.
 * @param {object} ruleParameters
 * @returns {string}
 */
function computeRuleVersion(ruleParameters) {
  return hashCanonicalJson(extractRuleParameters(ruleParameters));
}

const DEFAULT_PHASE1_RULE_VERSIONS = Object.freeze(
  new Set(DEFAULT_PHASE1_RULES.map((rawRule) => computeRuleVersion(validateRuleParameters(rawRule))))
);

function rowToRuleConfig(row) {
  const config = {
    schema_version: row.schema_version,
    rule_id: row.rule_id,
    vertical: row.vertical,
    rule_version_tag: row.rule_version_tag,
    proximity_threshold_meters: row.proximity_threshold_meters,
    zone_a_min_meters: row.zone_a_min_meters,
    presence_timer_seconds: row.presence_timer_seconds,
    arrival_window_seconds: row.arrival_window_seconds,
  };
  if (row.vertical_params_json !== null && row.vertical_params_json !== undefined) {
    config.vertical_params = JSON.parse(row.vertical_params_json);
  }
  config.canonicalization = row.canonicalization;
  config.rule_version = row.rule_version;
  config.created_at = row.created_at;
  return config;
}

class EngineService {
  /**
   * @param {import('node:sqlite').DatabaseSync} db
   * @param {{ seedDefaults?: boolean, freezeDefaultRules?: boolean }} [options]
   */
  constructor(db, options = {}) {
    this.db = db;
    this.freezeDefaultRules = options.freezeDefaultRules !== false;
    if (options.seedDefaults !== false) {
      this.seedDefaults();
    }
  }

  /**
   * Idempotently seed the 3 Phase 1 default rule configurations.
   */
  seedDefaults() {
    const insertStmt = this.db.prepare(`
      INSERT OR IGNORE INTO engine_rules (
        rule_version,
        rule_id,
        vertical,
        rule_version_tag,
        proximity_threshold_meters,
        zone_a_min_meters,
        presence_timer_seconds,
        arrival_window_seconds,
        vertical_params_json,
        canonicalization,
        schema_version,
        created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'RFC8785-JCS', '1.0.0', ?)
    `);

    const seededAt = '2026-12-09T00:00:00Z';
    for (const rawRule of DEFAULT_PHASE1_RULES) {
      const params = validateRuleParameters(rawRule);
      const ruleVersion = computeRuleVersion(params);
      insertStmt.run(
        ruleVersion,
        params.rule_id,
        params.vertical,
        params.rule_version_tag,
        params.proximity_threshold_meters,
        params.zone_a_min_meters,
        params.presence_timer_seconds,
        params.arrival_window_seconds,
        params.vertical_params ? JSON.stringify(params.vertical_params) : null,
        seededAt
      );
    }
  }

  /**
   * Register a versioned rule configuration and compute its RFC 8785 rule_version hash.
   * @param {object} body
   * @returns {object}
   */
  createRule(body) {
    const params = validateRuleParameters(body);
    const ruleVersion = computeRuleVersion(params);

    const byVersion = this.db
      .prepare('SELECT * FROM engine_rules WHERE rule_version = ?')
      .get(ruleVersion);
    if (byVersion) {
      throw new ConflictError(
        'RULE_VERSION_ALREADY_EXISTS',
        `Rule with rule_version '${ruleVersion}' already exists`,
        { rule_version: ruleVersion }
      );
    }

    const byVerticalTag = this.db
      .prepare('SELECT * FROM engine_rules WHERE vertical = ? AND rule_version_tag = ?')
      .get(params.vertical, params.rule_version_tag);
    if (byVerticalTag) {
      throw new ConflictError(
        'RULE_VERSION_TAG_CONFLICT',
        `Rule for vertical '${params.vertical}' with tag '${params.rule_version_tag}' already exists`,
        {
          vertical: params.vertical,
          rule_version_tag: params.rule_version_tag,
          existing_rule_version: byVerticalTag.rule_version,
        }
      );
    }

    const createdAt = new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO engine_rules (
          rule_version,
          rule_id,
          vertical,
          rule_version_tag,
          proximity_threshold_meters,
          zone_a_min_meters,
          presence_timer_seconds,
          arrival_window_seconds,
          vertical_params_json,
          canonicalization,
          schema_version,
          created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'RFC8785-JCS', '1.0.0', ?)
      `)
      .run(
        ruleVersion,
        params.rule_id,
        params.vertical,
        params.rule_version_tag,
        params.proximity_threshold_meters,
        params.zone_a_min_meters,
        params.presence_timer_seconds,
        params.arrival_window_seconds,
        params.vertical_params ? JSON.stringify(params.vertical_params) : null,
        createdAt
      );

    const inserted = this.db
      .prepare('SELECT * FROM engine_rules WHERE rule_version = ?')
      .get(ruleVersion);
    return rowToRuleConfig(inserted);
  }

  /**
   * List versioned rule configurations, optionally filtered by vertical.
   * @param {{ vertical?: string }} [filter]
   * @returns {object[]}
   */
  listRules(filter = {}) {
    if (filter.vertical !== undefined && filter.vertical !== null && filter.vertical !== '') {
      if (!VERTICALS.includes(filter.vertical)) {
        throw new BadRequestError(
          'INVALID_VERTICAL',
          `vertical must be one of: ${VERTICALS.join(', ')}`
        );
      }
      const rows = this.db
        .prepare('SELECT * FROM engine_rules WHERE vertical = ? ORDER BY created_at ASC, rule_version_tag ASC')
        .all(filter.vertical);
      return rows.map(rowToRuleConfig);
    }

    const rows = this.db
      .prepare('SELECT * FROM engine_rules ORDER BY created_at ASC, vertical ASC, rule_version_tag ASC')
      .all();
    return rows.map(rowToRuleConfig);
  }

  /**
   * Get rule configuration by vertical and version (semver tag or sha256:... hash).
   * @param {string} vertical
   * @param {string} version
   * @returns {object}
   */
  getRuleByVerticalAndVersion(vertical, version) {
    if (!VERTICALS.includes(vertical)) {
      throw new BadRequestError(
        'INVALID_VERTICAL',
        `vertical must be one of: ${VERTICALS.join(', ')}`
      );
    }
    if (!version || typeof version !== 'string') {
      throw new BadRequestError('INVALID_FIELD', 'version path parameter is required');
    }

    const row = version.startsWith('sha256:')
      ? this.db
          .prepare('SELECT * FROM engine_rules WHERE vertical = ? AND rule_version = ?')
          .get(vertical, version)
      : this.db
          .prepare('SELECT * FROM engine_rules WHERE vertical = ? AND rule_version_tag = ?')
          .get(vertical, version);

    if (!row) {
      throw new NotFoundError(
        'RULE_NOT_FOUND',
        `Rule not found for vertical '${vertical}' and version '${version}'`
      );
    }
    return rowToRuleConfig(row);
  }

  /**
   * Look up and verify rule pinning at commitment creation time.
   * @param {{ vertical: string, rule_id: string, rule_version_tag: string, expected_rule_version?: string }} req
   * @returns {{ rule_version: string, rule_snapshot: object }}
   */
  resolveAndPinRule(req) {
    const rowByTag = this.db
      .prepare('SELECT * FROM engine_rules WHERE vertical = ? AND rule_version_tag = ?')
      .get(req.vertical, req.rule_version_tag);

    let row = rowByTag;
    if (!row && req.expected_rule_version) {
      const rowByHash = this.db
        .prepare('SELECT * FROM engine_rules WHERE vertical = ? AND rule_version = ?')
        .get(req.vertical, req.expected_rule_version);
      if (rowByHash) {
        throw new ConflictError(
          'RULE_VERSION_TAG_MISMATCH',
          `expected_rule_version '${req.expected_rule_version}' belongs to tag '${rowByHash.rule_version_tag}', not '${req.rule_version_tag}'`
        );
      }
    }

    if (!row) {
      throw new NotFoundError(
        'RULE_NOT_FOUND',
        `Rule not found for vertical '${req.vertical}' and rule_version_tag '${req.rule_version_tag}'`
      );
    }

    const ruleConfig = rowToRuleConfig(row);
    if (ruleConfig.rule_id !== req.rule_id) {
      throw new ConflictError(
        'RULE_ID_MISMATCH',
        `Requested rule_id '${req.rule_id}' does not match registered rule_id '${ruleConfig.rule_id}'`,
        { expected_rule_id: ruleConfig.rule_id, provided_rule_id: req.rule_id }
      );
    }

    const ruleSnapshot = extractRuleParameters(ruleConfig);
    const computedRuleVersion = computeRuleVersion(ruleSnapshot);
    if (computedRuleVersion !== ruleConfig.rule_version) {
      throw new ConflictError(
        'RULE_INTEGRITY_ERROR',
        'Stored rule_version hash failed canonical verification'
      );
    }

    if (req.expected_rule_version !== undefined && req.expected_rule_version !== computedRuleVersion) {
      throw new ConflictError(
        'RULE_VERSION_MISMATCH',
        `expected_rule_version '${req.expected_rule_version}' does not match Engine rule_version '${computedRuleVersion}'`,
        {
          expected_rule_version: req.expected_rule_version,
          actual_rule_version: computedRuleVersion,
        }
      );
    }

    if (this.freezeDefaultRules && !DEFAULT_PHASE1_RULE_VERSIONS.has(computedRuleVersion)) {
      throw new ForbiddenError(
        'RULE_NOT_ALLOWLISTED',
        `Rule '${computedRuleVersion}' is not in the Phase 1 allowlisted default rules`,
        { rule_version: computedRuleVersion }
      );
    }

    return {
      rule_version: computedRuleVersion,
      rule_snapshot: ruleSnapshot,
    };
  }
}

module.exports = {
  EngineService,
  computeRuleVersion,
  extractRuleParameters,
  DEFAULT_PHASE1_RULE_VERSIONS,
};
