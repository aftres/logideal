// LogiDeal cross-machine protocol schema v0 — zero-dependency JSON Schema subset validator.
// Only node: builtins. Supported keywords: type / properties / required / additionalProperties /
// enum / pattern / minimum / maximum / minLength / maxLength / items / oneOf / anyOf.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { canonicalize as canonicalizeCanonical } from '../src/canonical.js';

const here = dirname(fileURLToPath(import.meta.url));
const load = (file) => JSON.parse(readFileSync(join(here, file), 'utf8'));

export const SCHEMAS = {
  envelope: load('envelope.schema.json'),
  'deal-card': load('deal-card.schema.json'),
  'evidence-card': load('evidence-card.schema.json'),
  verdict: load('verdict.schema.json'),
  record: load('record.schema.json'),
};

// ===== canonicalize: 唯一实现在 src/canonical.js（跨机签名与 schema 测试共用） =====
export const canonicalize = canonicalizeCanonical;

// ===== validator =====
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

const typeOk = (t, v) => {
  switch (t) {
    case 'string': return typeof v === 'string';
    case 'number': return typeof v === 'number' && Number.isFinite(v);
    case 'integer': return Number.isInteger(v);
    case 'boolean': return typeof v === 'boolean';
    case 'null': return v === null;
    case 'array': return Array.isArray(v);
    case 'object': return isObject(v);
    default: return true;
  }
};

const equal = (a, b) =>
  a === b ||
  ((isObject(a) || Array.isArray(a)) && (isObject(b) || Array.isArray(b)) &&
    canonicalize(a) === canonicalize(b));

const joinPath = (path, key) => (path === '' ? key : `${path}.${key}`);

function check(schema, value, path, errors) {
  if (!isObject(schema)) return;
  const at = path === '' ? '(root)' : path;

  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => typeOk(t, value))) {
      errors.push(`${at}: expected ${types.join(' or ')}`);
      return;
    }
  }
  if (schema.enum !== undefined && !schema.enum.some((e) => equal(e, value))) {
    errors.push(`${at}: value not in enum [${schema.enum.map((e) => JSON.stringify(e)).join(', ')}]`);
  }
  if (typeof value === 'string') {
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) {
      errors.push(`${at}: does not match pattern ${schema.pattern}`);
    }
    const len = [...value].length;
    if (schema.minLength !== undefined && len < schema.minLength) {
      errors.push(`${at}: length must be >= ${schema.minLength}`);
    }
    if (schema.maxLength !== undefined && len > schema.maxLength) {
      errors.push(`${at}: length must be <= ${schema.maxLength}`);
    }
  }
  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      errors.push(`${at}: must be >= ${schema.minimum}`);
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      errors.push(`${at}: must be <= ${schema.maximum}`);
    }
  }
  if (isObject(value)) {
    const props = isObject(schema.properties) ? schema.properties : {};
    if (Array.isArray(schema.required)) {
      for (const k of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(value, k)) {
          errors.push(`${joinPath(path, k)}: required property missing`);
        }
      }
    }
    if (schema.additionalProperties === false) {
      for (const k of Object.keys(value)) {
        if (!(k in props)) errors.push(`${joinPath(path, k)}: additional property not allowed`);
      }
    }
    for (const [k, sub] of Object.entries(props)) {
      if (Object.prototype.hasOwnProperty.call(value, k)) check(sub, value[k], joinPath(path, k), errors);
    }
  }
  if (Array.isArray(value) && schema.items !== undefined) {
    if (Array.isArray(schema.items)) {
      // tuple form: exact positional match (e.g. record.parties = exactly 2 wallet ids)
      if (value.length !== schema.items.length) {
        errors.push(`${at}: expected exactly ${schema.items.length} items`);
      } else {
        schema.items.forEach((sub, i) => check(sub, value[i], joinPath(path, String(i)), errors));
      }
    } else {
      value.forEach((item, i) => check(schema.items, item, joinPath(path, String(i)), errors));
    }
  }
  if (Array.isArray(schema.anyOf)) {
    const matched = schema.anyOf.some((sub) => {
      const tmp = [];
      check(sub, value, path, tmp);
      return tmp.length === 0;
    });
    if (!matched) errors.push(`${at}: does not match any anyOf schema`);
  }
  if (Array.isArray(schema.oneOf)) {
    let count = 0;
    for (const sub of schema.oneOf) {
      const tmp = [];
      check(sub, value, path, tmp);
      if (tmp.length === 0) count++;
    }
    if (count !== 1) errors.push(`${at}: must match exactly one oneOf schema`);
  }
}

export function validate(name, data) {
  const schema = SCHEMAS[name];
  if (!schema) return { ok: false, errors: [`unknown schema: ${name}`] };
  const errors = [];
  check(schema, data, '', errors);
  return { ok: errors.length === 0, errors };
}
