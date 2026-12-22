/**
 * Whether an id read back from a store is exactly the id the adapter asked for.
 * SECURITY: a column that compares without case or accents, as MySQL's default collations do, answers `ALICE` with the
 * row of `alice`. A number or bigint column of your own holds an id as the number the asked id spells in decimal.
 *
 * @param stored - The id as the row holds it.
 * @param asked  - The id the adapter looked up.
 */
export function iamIsExactId(stored: unknown, asked: string): boolean {
  if (typeof stored === 'string') return stored === asked
  return (typeof stored === 'number' || typeof stored === 'bigint') && String(stored) === asked
}
