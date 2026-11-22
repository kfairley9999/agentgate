/**
 * Deterministic JSON used for audit hashes.
 * Keys are sorted, `undefined` is dropped, and no insignificant whitespace is emitted.
 */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

function sortValue(value: unknown): unknown {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      return null;
    }
    return value === undefined ? null : value;
  }
  if (Array.isArray(value)) {
    return value.map(sortValue);
  }
  const rec = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(rec).sort()) {
    const v = rec[key];
    if (v === undefined) continue;
    out[key] = sortValue(v);
  }
  return out;
}
