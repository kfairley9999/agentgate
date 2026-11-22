const DEFAULT_KEY =
  /pass(word|phrase)|secret|token|authorization|api[_-]?key|cookie|private[_-]?key|credential/i;

export function redact(value: unknown, additionalKeys: readonly string[] = [], depth = 0): unknown {
  if (depth > 8) return '[truncated]';
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.map((item) => redact(item, additionalKeys, depth + 1));
  }
  const rec = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(rec)) {
    if (isSensitiveKey(key, additionalKeys)) {
      out[key] = '[redacted]';
    } else {
      out[key] = redact(v, additionalKeys, depth + 1);
    }
  }
  return out;
}

function isSensitiveKey(key: string, additional: readonly string[]): boolean {
  if (DEFAULT_KEY.test(key)) return true;
  const lower = key.toLowerCase();
  return additional.some((k) => k.toLowerCase() === lower);
}
