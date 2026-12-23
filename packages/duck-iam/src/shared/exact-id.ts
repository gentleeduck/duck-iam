import { throwIamError } from '../core/errors'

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

/**
 * Refuses an id because the store holds another spelling of it, which its column does not tell apart from this one.
 * The caller decides when: a read when no row holds the id itself, a write or a delete whenever the other is stored.
 * SECURITY: read as absent, a bag stored under the other spelling would no longer meet the deny that tests it, and a
 * write or a delete, whose `WHERE` compares as the column does, would reach the other spelling's row too. The message
 * names the parameter, never either id.
 *
 * @param name - The parameter that holds the id, such as `'subjectId'`.
 * @throws Always, `IAM_ENGINE_PARAM_INVALID` with `reason: 'collides'`.
 */
export function iamRefuseOtherSpelling(name: string): never {
  throwIamError('IAM_ENGINE_PARAM_INVALID', { name, reason: 'collides' })
}
