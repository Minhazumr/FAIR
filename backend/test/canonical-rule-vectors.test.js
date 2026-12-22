'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { canonicalize, hashCanonicalJson } = require('../src/common/canonical-json');
const { canonicalizeJson: recorderCanonicalize, sha256Prefixed: recorderSha256 } = require('../../recorder/src/canonical');
const { openDatabase } = require('../src/common/db');
const { EngineService, computeRuleVersion } = require('../src/engine');
const { ConflictError, BadRequestError, NotFoundError } = require('../src/common/errors');
const { assertValidSchema } = require('./helpers/schema-validator');

const VECTORS_PATH = path.resolve(
  __dirname,
  '../../docs/schemas/examples/canonical-rule-vectors.json'
);
const JCS_VECTORS_PATH = path.resolve(
  __dirname,
  '../../docs/schemas/examples/canonical-jcs-vectors.json'
);

describe('RFC 8785 Canonical JSON & Rule-Version Pinning', () => {
  it('matches all 3 golden canonical_json and rule_version SHA-256 vectors', () => {
    const { vectors } = JSON.parse(fs.readFileSync(VECTORS_PATH, 'utf8'));
    assert.equal(vectors.length, 3);

    for (const vec of vectors) {
      const actualCanonical = canonicalize(vec.rule_parameters);
      assert.equal(actualCanonical, vec.canonical_json, `Canonical JSON mismatch for ${vec.vertical}`);

      const actualHash = hashCanonicalJson(vec.rule_parameters);
      assert.equal(actualHash, vec.rule_version, `SHA-256 rule_version mismatch for ${vec.vertical}`);
      assert.equal(computeRuleVersion(vec.rule_parameters), vec.rule_version);

      // Permuting insertion order must yield identical canonical output and hash
      const reversedEntries = Object.entries(vec.rule_parameters).reverse();
      const reordered = Object.fromEntries(reversedEntries);
      assert.equal(computeRuleVersion(reordered), vec.rule_version);
    }
  });

  it('backend canonical-json agrees with recorder/src/canonical on all JCS vectors', () => {
    const { vectors } = JSON.parse(fs.readFileSync(JCS_VECTORS_PATH, 'utf8'));
    assert.ok(vectors.length >= 4);

    for (const vec of vectors) {
      const backendCanonical = canonicalize(vec.input);
      const recorderCanonical = recorderCanonicalize(vec.input);
      assert.equal(backendCanonical, vec.canonical_json, `Backend JCS mismatch for ${vec.name}`);
      assert.equal(recorderCanonical, vec.canonical_json, `Recorder JCS mismatch for ${vec.name}`);
      assert.equal(backendCanonical, recorderCanonical);

      const backendHash = hashCanonicalJson(vec.input);
      const recorderHash = recorderSha256(recorderCanonical);
      assert.equal(backendHash, vec.sha256, `Backend sha256 mismatch for ${vec.name}`);
      assert.equal(recorderHash, vec.sha256, `Recorder sha256 mismatch for ${vec.name}`);
      assert.equal(backendHash, recorderHash);
    }
  });

  it('handles RFC 8785 edge cases (UTF-16 key sort, -0, nested objects, undefined omission)', () => {
    const obj = {
      b: -0,
      a: { z: true, a: [1, 'hi', null] },
      skip: undefined,
    };
    assert.equal(canonicalize(obj), '{"a":{"a":[1,"hi",null],"z":true},"b":0}');
  });

  it('seeds all 3 default Phase 1 rules idempotently and supports lookup by tag or sha256 hash', () => {
    const db = openDatabase(':memory:');
    try {
      const engine = new EngineService(db);
      // Calling seedDefaults again must be an idempotent no-op
      engine.seedDefaults();

      const allRules = engine.listRules();
      assert.equal(allRules.length, 3);

      const { vectors } = JSON.parse(fs.readFileSync(VECTORS_PATH, 'utf8'));
      for (const vec of vectors) {
        const byTag = engine.getRuleByVerticalAndVersion(vec.vertical, '1.0.0');
        const byHash = engine.getRuleByVerticalAndVersion(vec.vertical, vec.rule_version);
        assert.deepEqual(byTag, byHash);
        assert.equal(byTag.rule_version, vec.rule_version);
        assertValidSchema(byTag, 'rule-config.schema.json');
      }
    } finally {
      db.close();
    }
  });

  it('registers new rule versions, rejects conflicts (409) and invalid thresholds (400)', () => {
    const db = openDatabase(':memory:');
    try {
      const engine = new EngineService(db);

      const created = engine.createRule({
        rule_id: 'rule_textbook_exchange',
        vertical: 'textbook_exchange',
        rule_version_tag: '1.1.0',
        proximity_threshold_meters: 75,
        zone_a_min_meters: 1500,
        presence_timer_seconds: 240,
        arrival_window_seconds: 1200,
        vertical_params: { campus_only: true },
      });

      assertValidSchema(created, 'rule-config.schema.json');
      assert.match(created.rule_version, /^sha256:[0-9a-f]{64}$/);
      assert.equal(engine.listRules({ vertical: 'textbook_exchange' }).length, 2);

      // Duplicate tag conflict
      assert.throws(
        () =>
          engine.createRule({
            rule_id: 'rule_textbook_exchange',
            vertical: 'textbook_exchange',
            rule_version_tag: '1.1.0',
            proximity_threshold_meters: 80,
            zone_a_min_meters: 1500,
            presence_timer_seconds: 240,
            arrival_window_seconds: 1200,
          }),
        (err) => err instanceof ConflictError && err.statusCode === 409
      );

      // Invalid threshold: zone_a_min_meters <= proximity_threshold_meters
      assert.throws(
        () =>
          engine.createRule({
            rule_id: 'rule_textbook_exchange',
            vertical: 'textbook_exchange',
            rule_version_tag: '1.2.0',
            proximity_threshold_meters: 500,
            zone_a_min_meters: 500,
            presence_timer_seconds: 300,
            arrival_window_seconds: 900,
          }),
        (err) => err instanceof BadRequestError && err.statusCode === 400
      );

      // Missing rule -> 404
      assert.throws(
        () => engine.getRuleByVerticalAndVersion('tutor_booking', '9.9.9'),
        (err) => err instanceof NotFoundError && err.statusCode === 404
      );
    } finally {
      db.close();
    }
  });
});
