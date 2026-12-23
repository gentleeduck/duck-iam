import { throwIamError } from '../core/errors'
import { asKeptAsUtf8 } from './well-formed'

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
 * Whether a row a write or a delete by `asked` reached is the row asked for: its id is exactly `asked`, or `asked` as a
 * store that keeps text as UTF-8 keeps it ({@link asKeptAsUtf8}).
 * SECURITY: such a store keeps half of a surrogate pair as U+FFFD, so it cannot hold `r\uD800` and `r\uFFFD` apart, and
 * its own `WHERE` for `r\uD800` reaches the row kept as `r\uFFFD`. That is the same row, not another spelling, and
 * refusing it left a role or policy 6.0.0 saved under such an id beyond a delete by the id it was saved with. Case,
 * width and accents still differ: `R\uD800` is another spelling of `r\uFFFD`. Only for a write or a delete. A read by
 * such an id names no row, as {@link iamIsExactId} answers.
 *
 * @param stored - The id as the row holds it.
 * @param asked  - The id the adapter writes or deletes by.
 */
export function iamIsSameStoredId(stored: unknown, asked: string): boolean {
  return iamIsExactId(stored, asked) || (typeof stored === 'string' && stored === asKeptAsUtf8(asked))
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
