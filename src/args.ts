import { AgentGateError, ErrorCode } from './errors.js';
import type { ArgSchema, ObjectArgSchema } from './types.js';

export interface ArgViolation {
  path: string;
  message: string;
}

const MAX_STRING_FOR_REGEX = 10_000;

export function validateArgs(
  schema: ObjectArgSchema,
  args: unknown,
): { ok: true; value: Record<string, unknown> } | { ok: false; violations: ArgViolation[] } {
  const violations: ArgViolation[] = [];
  const result = checkSchema(schema, args, '', violations);
  if (violations.length > 0) {
    return { ok: false, violations };
  }
  if (
    result === undefined ||
    typeof result !== 'object' ||
    Array.isArray(result) ||
    result === null
  ) {
    return { ok: false, violations: [{ path: '', message: 'arguments must be an object' }] };
  }
  return { ok: true, value: result as Record<string, unknown> };
}

export function throwOnArgViolations(
  violations: ArgViolation[],
  agentId: string,
  tool: string,
): never {
  throw new AgentGateError(ErrorCode.ARGUMENT_CONSTRAINT, formatViolations(violations), {
    agentId,
    tool,
    details: { violations },
  });
}

export function formatViolations(violations: ArgViolation[]): string {
  return violations.map((v) => `${v.path || 'arguments'}: ${v.message}`).join('; ');
}

function checkSchema(
  schema: ArgSchema,
  value: unknown,
  path: string,
  violations: ArgViolation[],
): unknown {
  switch (schema.type) {
    case 'string':
      return checkString(schema, value, path, violations);
    case 'number':
    case 'integer':
      return checkNumber(schema, value, path, violations);
    case 'boolean':
      if (typeof value !== 'boolean') {
        violations.push({ path, message: 'expected a boolean' });
        return value;
      }
      return value;
    case 'array':
      return checkArray(schema, value, path, violations);
    case 'object':
      return checkObject(schema, value, path, violations);
  }
}

function checkString(
  schema: Extract<ArgSchema, { type: 'string' }>,
  value: unknown,
  path: string,
  violations: ArgViolation[],
): unknown {
  if (typeof value !== 'string') {
    violations.push({ path, message: 'expected a string' });
    return value;
  }
  if (schema.minLength !== undefined && value.length < schema.minLength) {
    violations.push({ path, message: `shorter than minLength ${schema.minLength}` });
  }
  if (schema.maxLength !== undefined && value.length > schema.maxLength) {
    violations.push({ path, message: `longer than maxLength ${schema.maxLength}` });
  }
  if (schema.enum && !schema.enum.includes(value)) {
    violations.push({ path, message: `not in enum` });
  }
  if (value.length > MAX_STRING_FOR_REGEX) {
    if (schema.pattern !== undefined || schema.denyPattern !== undefined) {
      violations.push({
        path,
        message: `string is too long to apply pattern checks (max ${MAX_STRING_FOR_REGEX})`,
      });
    }
    return value;
  }
  if (schema.pattern !== undefined) {
    try {
      if (!new RegExp(schema.pattern, 'u').test(value)) {
        violations.push({ path, message: 'does not match required pattern' });
      }
    } catch {
      violations.push({ path, message: 'policy pattern failed to compile' });
    }
  }
  if (schema.denyPattern !== undefined) {
    try {
      if (new RegExp(schema.denyPattern, 'u').test(value)) {
        violations.push({ path, message: 'matches a denied pattern' });
      }
    } catch {
      violations.push({ path, message: 'policy denyPattern failed to compile' });
    }
  }
  return value;
}

function checkNumber(
  schema: Extract<ArgSchema, { type: 'number' | 'integer' }>,
  value: unknown,
  path: string,
  violations: ArgViolation[],
): unknown {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    violations.push({ path, message: 'expected a finite number' });
    return value;
  }
  if (schema.type === 'integer' && !Number.isInteger(value)) {
    violations.push({ path, message: 'expected an integer' });
  }
  if (schema.min !== undefined && value < schema.min) {
    violations.push({ path, message: `below min ${schema.min}` });
  }
  if (schema.max !== undefined && value > schema.max) {
    violations.push({ path, message: `above max ${schema.max}` });
  }
  return value;
}

function checkArray(
  schema: Extract<ArgSchema, { type: 'array' }>,
  value: unknown,
  path: string,
  violations: ArgViolation[],
): unknown {
  if (!Array.isArray(value)) {
    violations.push({ path, message: 'expected an array' });
    return value;
  }
  if (schema.minItems !== undefined && value.length < schema.minItems) {
    violations.push({ path, message: `fewer than minItems ${schema.minItems}` });
  }
  if (schema.maxItems !== undefined && value.length > schema.maxItems) {
    violations.push({ path, message: `more than maxItems ${schema.maxItems}` });
  }
  if (schema.items) {
    const items = schema.items;
    value.forEach((item, i) => {
      checkSchema(items, item, `${path}[${i}]`, violations);
    });
  }
  return value;
}

function checkObject(
  schema: ObjectArgSchema,
  value: unknown,
  path: string,
  violations: ArgViolation[],
): unknown {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    violations.push({ path: path || 'arguments', message: 'expected an object' });
    return value;
  }
  const rec = value as Record<string, unknown>;
  const properties = schema.properties ?? {};
  const required = schema.required ?? [];
  const additional = schema.additionalProperties ?? false;

  for (const key of required) {
    if (!(key in rec) || rec[key] === undefined) {
      violations.push({
        path: joinPath(path, key),
        message: 'required property is missing',
      });
    }
  }

  for (const key of Object.keys(rec)) {
    const propSchema = properties[key];
    if (propSchema) {
      checkSchema(propSchema, rec[key], joinPath(path, key), violations);
    } else if (!additional) {
      violations.push({
        path: joinPath(path, key),
        message: 'unexpected property (additionalProperties is false)',
      });
    }
  }
  return rec;
}

function joinPath(base: string, key: string): string {
  return base ? `${base}.${key}` : key;
}
