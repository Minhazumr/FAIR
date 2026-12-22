'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { SchemaValidator, computeRuleVersion } = require('../src/schema-validator');

const EXAMPLES_DIR = path.resolve(__dirname, '..', '..', 'docs', 'schemas', 'examples');

function loadExample(name) {
  return JSON.parse(fs.readFileSync(path.join(EXAMPLES_DIR, name), 'utf8'));
}

describe('SchemaValidator & RFC 8785 rule_version pinning', () => {
  const validator = new SchemaValidator();

  it('validates all official Stage 0 golden examples against docs/schemas/*.schema.json', () => {
    const commitment = loadExample('commitment.example.json');
    assert.deepEqual(validator.validate(commitment, 'commitment.schema.json').errors, []);

    const proximityProof = loadExample('proximity-proof.example.json');
    assert.deepEqual(validator.validate(proximityProof, 'proximity-proof.schema.json').errors, []);

    const receiptProof = loadExample('receipt-proof.example.json');
    assert.deepEqual(validator.validate(receiptProof, 'receipt-proof.schema.json').errors, []);

    const recorderEvent = loadExample('recorder-event.example.json');
    assert.deepEqual(validator.validate(recorderEvent, 'recorder-event.schema.json').errors, []);

    const ruleConfig = loadExample('rule-config.example.json');
    assert.deepEqual(validator.validate(ruleConfig, 'rule-config.schema.json').errors, []);

    const scoringStub = loadExample('scoring-stub.example.json');
    assert.deepEqual(validator.validate(scoringStub, 'scoring-stub.schema.json').errors, []);
  });

  it('matches all canonical rule_version SHA-256 vectors', () => {
    const vectorsFile = loadExample('canonical-rule-vectors.json');
    for (const vec of vectorsFile.vectors) {
      assert.equal(computeRuleVersion(vec.rule_parameters), vec.rule_version);
    }
  });

  it('rejects malformed payloads and unknown properties', () => {
    const badRule = { ...loadExample('rule-config.example.json'), extra_field: true };
    const res = validator.validate(badRule, 'rule-config.schema.json');
    assert.equal(res.valid, false);
    assert.ok(res.errors.some((e) => e.includes('extra_field')));

    const badScoring = {
      ...loadExample('scoring-stub.example.json').output,
      activity_points_delta: 10,
    };
    const stubRes = validator.validate(badScoring, 'scoring-stub.schema.json', 'ScoringOutput');
    assert.equal(stubRes.valid, false);
  });
});
