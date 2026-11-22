import { createHash } from 'node:crypto';
import { appendFile, mkdir, readFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { canonicalJson } from './canonical.js';
import { AgentGateError, ErrorCode } from './errors.js';
import { Mutex } from './mutex.js';
import type { AuditLog, AuditRecord, AuditVerifyReport } from './types.js';

export const GENESIS_HASH = '0'.repeat(64);

export function hashRecord(record: Omit<AuditRecord, 'hash'>): string {
  const payload = canonicalJson({
    id: record.id,
    seq: record.seq,
    timestamp: record.timestamp,
    prevHash: record.prevHash,
    agentId: record.agentId,
    role: record.role,
    tool: record.tool,
    arguments: record.arguments,
    decision: record.decision,
    reason: record.reason,
    code: record.code,
    taintSources: record.taintSources,
    cost: record.cost,
    approver: record.approver,
    latencyMs: record.latencyMs,
  });
  return createHash('sha256').update(payload).digest('hex');
}

export function verifyRecords(records: readonly AuditRecord[]): AuditVerifyReport {
  let prevHash = GENESIS_HASH;
  let expectedSeq = 1;
  for (const record of records) {
    if (record.seq !== expectedSeq) {
      return {
        ok: false,
        checked: expectedSeq - 1,
        failure: {
          seq: record.seq,
          id: record.id,
          reason: `expected seq ${expectedSeq}, found ${record.seq}`,
        },
      };
    }
    if (record.prevHash !== prevHash) {
      return {
        ok: false,
        checked: expectedSeq - 1,
        failure: {
          seq: record.seq,
          id: record.id,
          reason: 'prevHash does not match the previous record hash',
        },
      };
    }
    const expectedHash = hashRecord({ ...record });
    if (record.hash !== expectedHash) {
      return {
        ok: false,
        checked: expectedSeq - 1,
        failure: {
          seq: record.seq,
          id: record.id,
          reason: 'record hash does not match the canonical payload',
        },
      };
    }
    prevHash = record.hash;
    expectedSeq += 1;
  }
  return { ok: true, checked: records.length };
}

export class MemoryAuditLog implements AuditLog {
  private readonly records: AuditRecord[] = [];
  private readonly mutex = new Mutex();

  append(record: Omit<AuditRecord, 'seq' | 'prevHash' | 'hash'>): Promise<AuditRecord> {
    return this.mutex.run(() => {
      const prevHash = this.records.at(-1)?.hash ?? GENESIS_HASH;
      const seq = this.records.length + 1;
      const incomplete = { ...record, seq, prevHash };
      const full: AuditRecord = { ...incomplete, hash: hashRecord(incomplete) };
      this.records.push(full);
      return full;
    });
  }

  list(): Promise<readonly AuditRecord[]> {
    return Promise.resolve(this.records.slice());
  }

  verify(): Promise<AuditVerifyReport> {
    return Promise.resolve(verifyRecords(this.records));
  }
}

/**
 * Append-only JSONL audit log. Integrity is the hash chain; this class does not
 * make the underlying filesystem immutable. Use file permissions or WORM storage
 * if you need stronger guarantees. See THREAT_MODEL.md.
 */
export class FileAuditLog implements AuditLog {
  private loaded = false;
  private readonly records: AuditRecord[] = [];
  private readonly mutex = new Mutex();

  constructor(private readonly path: string) {}

  async append(record: Omit<AuditRecord, 'seq' | 'prevHash' | 'hash'>): Promise<AuditRecord> {
    return this.mutex.run(async () => {
      await this.ensureLoaded();
      const prevHash = this.records.at(-1)?.hash ?? GENESIS_HASH;
      const seq = this.records.length + 1;
      const incomplete = { ...record, seq, prevHash };
      const full: AuditRecord = { ...incomplete, hash: hashRecord(incomplete) };
      await mkdir(dirname(this.path), { recursive: true });
      await appendFile(this.path, `${JSON.stringify(full)}\n`, { encoding: 'utf8', mode: 0o600 });
      this.records.push(full);
      return full;
    });
  }

  async list(): Promise<readonly AuditRecord[]> {
    return this.mutex.run(async () => {
      await this.ensureLoaded();
      return this.records.slice();
    });
  }

  async verify(): Promise<AuditVerifyReport> {
    return this.mutex.run(async () => {
      await this.ensureLoaded();
      return verifyRecords(this.records);
    });
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    let raw: string;
    try {
      raw = await readFile(this.path, 'utf8');
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') {
        this.loaded = true;
        return;
      }
      throw err;
    }
    const lines = raw.split('\n').filter((line) => line.trim().length > 0);
    for (const line of lines) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(line) as unknown;
      } catch (cause) {
        throw new AgentGateError(ErrorCode.AUDIT_INTEGRITY, 'Audit log contains a malformed line', {
          cause,
        });
      }
      this.records.push(parsed as AuditRecord);
    }
    this.loaded = true;
  }
}
