import { describe, expect, it } from 'vitest';
import { validateArgs } from '../src/args.js';
import type { ObjectArgSchema } from '../src/types.js';

const schema: ObjectArgSchema = {
  type: 'object',
  required: ['name', 'count'],
  properties: {
    name: { type: 'string', minLength: 1, maxLength: 8, pattern: '^[a-z]+$' },
    count: { type: 'integer', min: 0, max: 10 },
    flag: { type: 'boolean' },
    tags: { type: 'array', items: { type: 'string', enum: ['a', 'b'] }, maxItems: 2 },
    nested: {
      type: 'object',
      properties: { n: { type: 'number', min: 0 } },
    },
    blocked: { type: 'string', denyPattern: 'secret' },
  },
};

describe('argument constraints', () => {
  it('accepts a valid object', () => {
    const result = validateArgs(schema, { name: 'ok', count: 2, flag: true });
    expect(result.ok).toBe(true);
  });

  it('rejects missing required fields, extra fields, and type errors', () => {
    expect(validateArgs(schema, { count: 1 }).ok).toBe(false);
    expect(validateArgs(schema, { name: 'ok', count: 1, extra: 1 }).ok).toBe(false);
    expect(validateArgs(schema, { name: 'OK', count: 1 }).ok).toBe(false);
    expect(validateArgs(schema, { name: 'ok', count: 1.5 }).ok).toBe(false);
    expect(validateArgs(schema, { name: 'ok', count: 99 }).ok).toBe(false);
    expect(validateArgs(schema, 'nope').ok).toBe(false);
  });

  it('validates arrays, enums, denyPattern, and nested objects', () => {
    expect(validateArgs(schema, { name: 'ok', count: 1, tags: ['c'] }).ok).toBe(false);
    expect(validateArgs(schema, { name: 'ok', count: 1, tags: ['a', 'b', 'a'] }).ok).toBe(false);
    expect(validateArgs(schema, { name: 'ok', count: 1, tags: ['a'] }).ok).toBe(true);
    expect(validateArgs(schema, { name: 'ok', count: 1, blocked: 'has secret inside' }).ok).toBe(
      false,
    );
    expect(validateArgs(schema, { name: 'ok', count: 1, nested: { n: -1 } }).ok).toBe(false);
    expect(validateArgs(schema, { name: 'ok', count: 1, nested: { n: 2 } }).ok).toBe(true);
  });
});
