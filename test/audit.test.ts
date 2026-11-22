import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  FileAuditLog,
  GENESIS_HASH,
  MemoryAuditLog,
  hashRecord,
  verifyRecords,
} from '../src/audit.js';
import type { AuditRecord } from '../src/types.js';
import { defined } from './helpers.js';

function sample(
  overrides: Partial<AuditRecord> = {},
): Omit<AuditRecord, 'seq' | 'prevHash' | 'hash'> {
  return {
    id: 'evt-1',
    timestamp: '2026-11-21T10:00:00.000Z',
    agentId: 'researcher-1',
    role: 'researcher',
    tool: 'web.search',
    arguments: { query: 'hi' },
    decision: 'allow',
    reason: 'policy.allow',
    code: 'OK',
    taintSources: [],
    cost: 0.01,
    approver: null,
    latencyMs: 1,
    ...overrides,
  };
}

describe('audit log', () => {
  it('chains hashes from the genesis value', async () => {
    const log = new MemoryAuditLog();
    const a = await log.append(sample({ id: 'a' }));
    const b = await log.append(sample({ id: 'b' }));
    expect(a.seq).toBe(1);
    expect(a.prevHash).toBe(GENESIS_HASH);
    expect(a.hash).toBe(hashRecord({ ...a }));
    expect(b.prevHash).toBe(a.hash);
    expect((await log.verify()).ok).toBe(true);
  });

  it('detects a mutated payload, a broken prevHash, and a missing sequence number', async () => {
    const log = new MemoryAuditLog();
    const a = await log.append(sample({ id: 'a' }));
    const b = await log.append(sample({ id: 'b' }));
    const records = [...(await log.list())];

    const mutated = { ...defined(records[1]), arguments: { query: 'tampered' } };
    expect(verifyRecords([defined(records[0]), mutated]).ok).toBe(false);

    const badPrev = {
      ...b,
      prevHash: 'f'.repeat(64),
      hash: hashRecord({ ...b, prevHash: 'f'.repeat(64) }),
    };
    expect(verifyRecords([a, badPrev]).ok).toBe(false);

    const skipped = { ...b, seq: 3 };
    expect(verifyRecords([a, { ...skipped, hash: hashRecord({ ...skipped }) }]).ok).toBe(false);
  });

  it('persists to JSONL and reloads with a verifiable chain', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'agentgate-audit-'));
    const path = join(dir, 'audit.jsonl');
    const first = new FileAuditLog(path);
    await first.append(sample({ id: 'a' }));
    await first.append(sample({ id: 'b' }));
    expect((await first.verify()).ok).toBe(true);

    const second = new FileAuditLog(path);
    const listed = await second.list();
    expect(listed).toHaveLength(2);
    expect((await second.verify()).ok).toBe(true);
    await second.append(sample({ id: 'c' }));
    expect((await second.list()).map((e) => e.id)).toEqual(['a', 'b', 'c']);

    const raw = await readFile(path, 'utf8');
    expect(raw.trim().split('\n')).toHaveLength(3);
  });

  it('serializes concurrent appends without breaking the chain', async () => {
    const log = new MemoryAuditLog();
    await Promise.all(Array.from({ length: 40 }, (_, i) => log.append(sample({ id: `e${i}` }))));
    const report = await log.verify();
    expect(report.ok).toBe(true);
    expect(report.checked).toBe(40);
    const seqs = (await log.list()).map((e) => e.seq);
    expect(seqs).toEqual(Array.from({ length: 40 }, (_, i) => i + 1));
  });

  it('rejects a malformed JSONL line', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'agentgate-audit-'));
    const path = join(dir, 'audit.jsonl');
    await writeFile(path, '{not json\n');
    const log = new FileAuditLog(path);
    await expect(log.list()).rejects.toMatchObject({ code: 'AUDIT_INTEGRITY' });
  });
});
