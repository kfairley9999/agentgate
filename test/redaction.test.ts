import { describe, expect, it } from 'vitest';
import { redact } from '../src/redaction.js';
import { makeGate } from './helpers.js';

describe('redaction', () => {
  it('redacts default and additional sensitive keys', () => {
    const out = redact(
      {
        password: 'p',
        api_key: 'k',
        token: 't',
        ssn: '111',
        ok: 'visible',
        nested: { secret: 's' },
      },
      ['ssn'],
    );
    expect(out).toEqual({
      password: '[redacted]',
      api_key: '[redacted]',
      token: '[redacted]',
      ssn: '[redacted]',
      ok: 'visible',
      nested: { secret: '[redacted]' },
    });
  });

  it('writes redacted arguments into the audit log', async () => {
    const { gate, audit } = makeGate();
    await gate
      .authorize({
        agentId: 'admin-1',
        tool: 'email.send',
        args: { to: 'x@y.z', subject: 's', body: 'b', apiKey: 'super-secret', ssn: '111-11-1111' },
      })
      .catch(() => undefined);
    // admin email.send allows additional properties
    const events = await audit.list();
    const last = events.at(-1);
    const args = last?.arguments as Record<string, unknown>;
    expect(args.apiKey).toBe('[redacted]');
    expect(args.ssn).toBe('[redacted]');
    expect(args.body).toBe('b');
  });
});
