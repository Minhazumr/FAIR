'use strict';

const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

const SCHEMAS_DIR = path.resolve(__dirname, '../../../docs/schemas');

function loadSchema(filename) {
  return JSON.parse(fs.readFileSync(path.join(SCHEMAS_DIR, filename), 'utf8'));
}

function resolveRef(ref, rootSchema) {
  if (!ref.startsWith('#/')) {
    throw new Error(`Unsupported $ref: ${ref}`);
  }
  const parts = ref.slice(2).split('/');
  let cur = rootSchema;
  for (const part of parts) {
    cur = cur[part];
    if (!cur) throw new Error(`Broken $ref: ${ref}`);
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
    errors.push(`${pointer}: expected type ${JSON.stringify(schema.type)}, got ${value === null ? 'null' : typeof value}`);
    return errors;
  }

  if ('const' in schema && value !== schema.const) {
    errors.push(`${pointer}: expected const ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}`);
  }

  if (schema.enum && !schema.enum.includes(value)) {
    errors.push(`${pointer}: expected one of ${JSON.stringify(schema.enum)}, got ${JSON.stringify(value)}`);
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
      errors.push(...validateAgainstSchema(item, schema.items, rootSchema, `${pointer}[${idx}]`));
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
      } else if (typeof schema.additionalProperties === 'object' && schema.additionalProperties !== null) {
        errors.push(
          ...validateAgainstSchema(v, schema.additionalProperties, rootSchema, `${pointer}.${k}`)
        );
      }
    }
  }

  return errors;
}

function assertValidSchema(value, schemaFilename, definitionName) {
  const root = loadSchema(schemaFilename);
  const target = definitionName ? root.definitions[definitionName] : root;
  const errs = validateAgainstSchema(value, target, root, definitionName || schemaFilename);
  assert.deepEqual(errs, [], `Schema validation failed for ${schemaFilename}:\n${errs.join('\n')}`);
}

module.exports = {
  loadSchema,
  assertValidSchema,
};
