import { describe, expect, it } from 'vitest';
import { FrozenClock } from '../src/clock.js';
import { isTainted, TaintTracker, unwrapValue, SUBSTRING_MIN_LENGTH } from '../src/taint.js';
import { START } from './helpers.js';

describe('taint tracker', () => {
  it('marks wrappers and unwraps recursively', () => {
    const t = new TaintTracker();
    const clock = new FrozenClock(START);
    const marked = t.mark({ body: 'hello world' }, { source: 'web', markedAt: clock.nowIso() });
    expect(isTainted(marked)).toBe(true);
    expect(unwrapValue(marked)).toEqual({ body: 'hello world' });
    expect(t.inspect(marked).map((x) => x.source)).toEqual(['web']);
  });

  it('detects exact matches for short strings and substrings for longer ones', () => {
    const t = new TaintTracker();
    const tag = { source: 'secret', markedAt: 't' };
    t.mark('abcd', tag);
    const long = 'x'.repeat(SUBSTRING_MIN_LENGTH);
    t.mark(long, tag);
    expect(t.inspect('abcd').length).toBe(1);
    expect(t.inspect('prefix-abcd-suffix').length).toBe(0);
    expect(t.inspect(`prefix-${long}-suffix`).length).toBe(1);
  });

  it('detects URL-encoded and base64 variants', () => {
    const t = new TaintTracker();
    const secret = 'session-cookie-99';
    t.mark(secret, { source: 'cookie', markedAt: 't' });
    expect(t.inspect(encodeURIComponent(secret)).length).toBe(1);
    expect(t.inspect(Buffer.from(secret, 'utf8').toString('base64')).length).toBe(1);
  });

  it('detects tainted fragments split across fields when concatenated', () => {
    const t = new TaintTracker();
    const secret = 'session-cookie-99';
    t.mark(secret, { source: 'cookie', markedAt: 't' });
    const mid = 8;
    const args = { a: secret.slice(0, mid), b: secret.slice(mid) };
    expect(t.inspect(args).length).toBe(0);
    expect(t.inspectConcatenated(args).length).toBe(1);
  });
});
