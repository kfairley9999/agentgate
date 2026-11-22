import type { TaintTag } from './types.js';

export const TAINT = Symbol.for('agentgate.taint');

export interface Tainted<T = unknown> {
  readonly [TAINT]: true;
  readonly value: T;
  readonly tags: readonly TaintTag[];
}

/** Strings shorter than this are only matched as a whole argument, not as a substring. */
export const SUBSTRING_MIN_LENGTH = 8;

export function isTainted(value: unknown): value is Tainted {
  return typeof value === 'object' && value !== null && TAINT in value && (value as Tainted)[TAINT];
}

export function unwrapValue(value: unknown): unknown {
  if (isTainted(value)) {
    return unwrapValue(value.value);
  }
  if (Array.isArray(value)) {
    return value.map(unwrapValue);
  }
  if (value !== null && typeof value === 'object') {
    const rec = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(rec)) {
      out[k] = unwrapValue(v);
    }
    return out;
  }
  return value;
}

export class TaintTracker {
  private readonly exact = new Map<string, TaintTag[]>();
  private readonly substrings: { needle: string; tags: TaintTag[] }[] = [];

  mark<T>(value: T, tag: TaintTag): Tainted<T> {
    this.register(value, tag);
    return Object.freeze({
      [TAINT]: true as const,
      value,
      tags: Object.freeze([tag]),
    });
  }

  inspect(value: unknown): TaintTag[] {
    const found: TaintTag[] = [];
    const seen = new Set<string>();
    const add = (tags: readonly TaintTag[]): void => {
      for (const tag of tags) {
        const key = `${tag.source}@${tag.markedAt}@${tag.reason ?? ''}`;
        if (!seen.has(key)) {
          seen.add(key);
          found.push(tag);
        }
      }
    };
    this.walk(value, add);
    return found;
  }

  /** For exfiltration-class sinks: also test the concatenation of all string leaves. */
  inspectConcatenated(value: unknown): TaintTag[] {
    const leaves: string[] = [];
    collectStrings(unwrapValue(value), leaves);
    const joined = leaves.join('');
    return this.inspect(joined);
  }

  private register(value: unknown, tag: TaintTag): void {
    if (isTainted(value)) {
      this.register(value.value, tag);
      return;
    }
    if (typeof value === 'string') {
      this.registerString(value, tag);
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value) this.register(item, tag);
      return;
    }
    if (value !== null && typeof value === 'object') {
      for (const item of Object.values(value as Record<string, unknown>)) {
        this.register(item, tag);
      }
    }
  }

  private registerString(value: string, tag: TaintTag): void {
    const variants = encodingVariants(value);
    for (const variant of variants) {
      const existing = this.exact.get(variant) ?? [];
      existing.push(tag);
      this.exact.set(variant, existing);
      if (variant.length >= SUBSTRING_MIN_LENGTH) {
        this.substrings.push({ needle: variant, tags: [tag] });
      }
    }
  }

  private walk(value: unknown, add: (tags: readonly TaintTag[]) => void): void {
    if (isTainted(value)) {
      add(value.tags);
      this.walk(value.value, add);
      return;
    }
    if (typeof value === 'string') {
      const exact = this.exact.get(value);
      if (exact) add(exact);
      for (const entry of this.substrings) {
        if (value.includes(entry.needle)) add(entry.tags);
      }
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value) this.walk(item, add);
      return;
    }
    if (value !== null && typeof value === 'object') {
      for (const item of Object.values(value as Record<string, unknown>)) {
        this.walk(item, add);
      }
    }
  }
}

function collectStrings(value: unknown, out: string[]): void {
  if (typeof value === 'string') {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const item of Object.values(value as Record<string, unknown>)) {
      collectStrings(item, out);
    }
  }
}

export function encodingVariants(value: string): string[] {
  const out = new Set<string>([value]);
  try {
    out.add(encodeURIComponent(value));
  } catch {
    // ignore
  }
  out.add(Buffer.from(value, 'utf8').toString('base64'));
  out.add(Buffer.from(value, 'utf8').toString('base64url'));
  const lower = value.toLowerCase();
  const upper = value.toUpperCase();
  if (lower !== value) out.add(lower);
  if (upper !== value) out.add(upper);
  return [...out];
}
