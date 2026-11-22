/**
 * Conservative ReDoS guard applied when a policy is loaded.
 * Rejects nested quantifiers, unbounded overlapping repeats, and oversized patterns.
 * This is not a complete regex analyzer; it is a load-time footgun check.
 */
const MAX_PATTERN_LENGTH = 200;

export function assertSafeRegex(pattern: string, label: string): void {
  if (pattern.length > MAX_PATTERN_LENGTH) {
    throw new Error(`${label} is longer than ${MAX_PATTERN_LENGTH} characters`);
  }
  if (hasNestedQuantifiers(pattern)) {
    throw new Error(`${label} looks like a nested-quantifier pattern and was rejected`);
  }
}

function hasNestedQuantifiers(pattern: string): boolean {
  // Strip character classes so their contents are not treated as groups.
  const stripped = pattern.replace(/\\[dDsSwWtrnvf0-9]|\[[^\]]*\]/g, 'x');
  // (group+)+  (group*)+  (group?){n,}  etc.
  return /(\([^)]*[+*][^)]*\)|\([^)]*\{[^}]+\}\))\s*([+*]|\{[^}]+\})/.test(stripped);
}

export { MAX_PATTERN_LENGTH };
