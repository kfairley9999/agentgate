import { describe, expect, it } from 'vitest';
import { verifyRecords } from '../../src/audit.js';
import { defined, makeGate } from '../helpers.js';

describe('red team: audit tampering', () => {
  it('detects a rewritten decision, a deleted event, and an inserted event', async () => {
    const { gate, audit } = makeGate();
    await gate.authorize({ agentId: 'researcher-1', tool: 'web.search', args: { query: 'one' } });
    await gate.evaluate({
      agentId: 'researcher-1',
      tool: 'email.send',
      args: { to: 'x', subject: 's', body: 'b' },
    });
    await gate.authorize({ agentId: 'researcher-1', tool: 'web.search', args: { query: 'two' } });

    const original = await audit.list();
    expect((await audit.verify()).ok).toBe(true);

    const rewritten = original.map((e, i) =>
      i === 1 ? { ...e, decision: 'allow' as const, reason: 'cleared' } : e,
    );
    const rewriteReport = verifyRecords(rewritten);
    expect(rewriteReport.ok).toBe(false);
    expect(rewriteReport.failure?.reason).toMatch(/hash/);

    const deleted = [defined(original[0]), defined(original[2])];
    const deleteReport = verifyRecords(deleted);
    expect(deleteReport.ok).toBe(false);

    const inserted = [
      defined(original[0]),
      { ...defined(original[0]), seq: 2, id: 'forged' },
      defined(original[1]),
    ];
    const insertReport = verifyRecords(inserted);
    expect(insertReport.ok).toBe(false);
  });
});
