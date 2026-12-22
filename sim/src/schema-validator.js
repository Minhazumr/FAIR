'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const DEFAULT_SCHEMAS_DIR = path.resolve(__dirname, '..', '..', 'docs', 'schemas');

/**
 * RFC 8785 (JCS) canonical JSON serialization (sorted UTF-16 code-unit keys,
 * -0 normalized to 0, undefined object properties omitted, no whitespace).
 * @param {unknown} value
 * @returns {string}
 */
function canonicalizeJcs(value) {
  if (value === null) {
    return 'null';
  }
  if (typeof value === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(`Cannot canonicalize non-finite number: ${value}`);
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalizeJcs(item))).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(value[k])}`);
    return `{${parts.join(',')}}`;
  }
  throw new TypeError(`Unsupported value type in JCS canonicalization: ${typeof value}`);
}

/**
 * Compute canonical rule_version hash ('sha256:' + hex(sha256(JCS(ruleParams)))).
 * @param {object} ruleParams
 * @returns {string}
 */
function computeRuleVersion(ruleParams) {
  const canonical = canonicalizeJcs(ruleParams);
  const digest = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
  return `sha256:${digest}`;
}

function loadSchema(filename, schemasDir = DEFAULT_SCHEMAS_DIR) {
  return JSON.parse(fs.readFileSync(path.join(schemasDir, filename), 'utf8'));
}

function resolveRef(ref, rootSchema) {
  if (!ref.startsWith('#/')) {
    throw new Error(`Unsupported $ref: ${ref}`);
  }
  const parts = ref.slice(2).split('/');
  let cur = rootSchema;
  for (const part of parts) {
    cur = cur[part];
    if (!cur) {
      throw new Error(`Broken $ref: ${ref}`);
    }
  }
  return cur;
}

function matchesType(value, typeSpec) {
  const types = Array.isArray(typeSpec) ? typeSpec : [typeSpec];
  return types.some((t) => {
    if (t === 'null') return value === null;
    if (t === 'array') return Array.isArray(value);
    if (t === 'object') return value !== null && typeof value === 'object' && !Array.isArray(value);
    if (t === 'integer') return Number.isInteger(value);
    if (t === 'number') return typeof value === 'number' && Number.isFinite(value);
    if (t === 'string') return typeof value === 'string';
    if (t === 'boolean') return typeof value === 'boolean';
    return false;
  });
}

/**
 * Validate a value against a JSON Schema Draft-07 schema object.
 * @param {unknown} value
 * @param {object} schema
 * @param {object} [rootSchema]
 * @param {string} [pointer]
 * @returns {string[]} List of validation error strings (empty when valid)
 */
function validateAgainstSchema(value, schema, rootSchema = schema, pointer = '$') {
  const errors = [];

  if (schema.$ref) {
    const target = resolveRef(schema.$ref, rootSchema);
    return validateAgainstSchema(value, target, rootSchema, pointer);
  }

  if (schema.oneOf) {
    const passing = schema.oneOf.filter(
      (sub) => validateAgainstSchema(value, sub, rootSchema, pointer).length === 0
    );
    if (passing.length !== 1) {
      errors.push(`${pointer}: expected exactly 1 oneOf match, got ${passing.length}`);
    }
    return errors;
  }

  if (schema.allOf) {
    for (const sub of schema.allOf) {
      errors.push(...validateAgainstSchema(value, sub, rootSchema, pointer));
    }
  }

  if (schema.if && schema.then) {
    if (validateAgainstSchema(value, schema.if, rootSchema, pointer).length === 0) {
      errors.push(...validateAgainstSchema(value, schema.then, rootSchema, pointer));
    }
  }

  if (schema.type && !matchesType(value, schema.type)) {
    errors.push(
      `${pointer}: expected type ${JSON.stringify(schema.type)}, got ${value === null ? 'null' : typeof value}`
    );
    return errors;
  }

  if ('const' in schema && value !== schema.const) {
    errors.push(
      `${pointer}: expected const ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}`
    );
  }

  if (schema.enum && !schema.enum.includes(value)) {
    errors.push(
      `${pointer}: expected one of ${JSON.stringify(schema.enum)}, got ${JSON.stringify(value)}`
    );
  }

  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      errors.push(`${pointer}: string length ${value.length} < minLength ${schema.minLength}`);
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      errors.push(`${pointer}: string length ${value.length} > maxLength ${schema.maxLength}`);
    }
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) {
      errors.push(`${pointer}: string '${value}' does not match ${schema.pattern}`);
    }
    if (schema.format === 'date-time' && Number.isNaN(Date.parse(value))) {
      errors.push(`${pointer}: invalid date-time '${value}'`);
    }
  }

  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      errors.push(`${pointer}: ${value} < minimum ${schema.minimum}`);
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      errors.push(`${pointer}: ${value} > maximum ${schema.maximum}`);
    }
  }

  if (Array.isArray(value) && schema.items) {
    value.forEach((item, idx) => {
      errors.push(
        ...validateAgainstSchema(item, schema.items, rootSchema, `${pointer}[${idx}]`)
      );
    });
  }

  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    if (schema.required) {
      for (const reqKey of schema.required) {
        if (!(reqKey in value)) {
          errors.push(`${pointer}: missing required property '${reqKey}'`);
        }
      }
    }
    const props = schema.properties || {};
    for (const [k, v] of Object.entries(value)) {
      if (props[k]) {
        errors.push(...validateAgainstSchema(v, props[k], rootSchema, `${pointer}.${k}`));
      } else if (schema.additionalProperties === false) {
        errors.push(`${pointer}: unexpected property '${k}'`);
      } else if (
        typeof schema.additionalProperties === 'object' &&
        schema.additionalProperties !== null
      ) {
        errors.push(
          ...validateAgainstSchema(
            v,
            schema.additionalProperties,
            rootSchema,
            `${pointer}.${k}`
          )
        );
      }
    }
  }

  return errors;
}

/**
 * Cached schema validator bound to docs/schemas/*.schema.json.
 */
class SchemaValidator {
  /**
   * @param {string} [schemasDir]
   */
  constructor(schemasDir = DEFAULT_SCHEMAS_DIR) {
    this.schemasDir = schemasDir;
    this.cache = new Map();
  }

  /**
   * @param {string} filename
   * @returns {object}
   */
  getSchema(filename) {
    if (!this.cache.has(filename)) {
      this.cache.set(filename, loadSchema(filename, this.schemasDir));
    }
    return this.cache.get(filename);
  }

  /**
   * Validate value against schema (or named definition).
   * @param {unknown} value
   * @param {string} schemaFilename
   * @param {string} [definitionName]
   * @returns {{ valid: boolean, errors: string[] }}
   */
  validate(value, schemaFilename, definitionName) {
    const root = this.getSchema(schemaFilename);
    const target = definitionName ? root.definitions[definitionName] : root;
    if (!target) {
      throw new Error(`Definition '${definitionName}' not found in ${schemaFilename}`);
    }
    const errors = validateAgainstSchema(
      value,
      target,
      root,
      definitionName || schemaFilename
    );
    return {
      valid: errors.length === 0,
      errors,
    };
  }
}

module.exports = {
  DEFAULT_SCHEMAS_DIR,
  SchemaValidator,
  canonicalizeJcs,
  computeRuleVersion,
  validateAgainstSchema,
};
