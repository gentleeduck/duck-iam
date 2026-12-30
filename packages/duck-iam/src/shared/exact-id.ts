import { throwIamError } from '../core/errors'
import { iamFoldedId } from './assignment-entries'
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

/** A grant as a store holds it, for {@link iamRevokeReach}. */
export interface IamHeldGrant {
  readonly role: string
  readonly scope?: string | null
}

/**
 * What a revoke of `(roleId, scope)` reaches among `held`, one subject's grants: `'held'` when it names one exactly,
 * `'roleId'` or `'scope'` when it names none but one under another spelling of that part, as {@link iamFoldedId}
 * folds them (`Org-1` or `org-1 ` for `org-1`, `Editor` for `editor`), else `'none'`. No `scope` names every scope.
 *
 * @param held    - The subject's grants as the store holds them.
 * @param roleId  - The role the revoke names.
 * @param scope   - The scope it names, or `undefined` for every scope of the role.
 */
export function iamRevokeReach(
  held: Iterable<IamHeldGrant>,
  roleId: string,
  scope: string | undefined,
): 'held' | 'roleId' | 'scope' | 'none' {
  let other: 'roleId' | 'scope' | 'none' = 'none'
  for (const grant of held) {
    const at = grant.scope ?? undefined
    if (grant.role === roleId && (scope === undefined || at === scope)) return 'held'
    if (other !== 'none' || iamFoldedId(grant.role) !== iamFoldedId(roleId)) continue
    if (scope === undefined) other = 'roleId'
    else if (at !== undefined && iamFoldedId(at) === iamFoldedId(scope))
      other = grant.role === roleId ? 'scope' : 'roleId'
  }
  return other
}

/**
 * Refuses a revoke that names no grant the subject holds while it holds one under another spelling of the role or the
 * scope, or, given `subjects`, while another spelling of the subject holds it. A revoke of a grant held under no
 * spelling stays a quiet no-op, and one held exactly removes that one only.
 * SECURITY: such a revoke removed nothing and said nothing, so the caller took the grant for gone while it kept
 * answering. Call it before the store removes anything, or once it removed nothing, on a store that tells the spellings
 * apart: one whose comparison takes them for one removes the grant.
 *
 * @param subjectId - The subject the revoke names.
 * @param held      - That subject's grants as the store holds them.
 * @param roleId    - The role the revoke names.
 * @param scope     - The scope it names, or `undefined` for every scope of the role.
 * @param subjects  - Every subject's grants, where reading them all is cheap, as in a memory or file store.
 * @throws `IAM_ENGINE_PARAM_INVALID` with `reason: 'collides'`, naming `subjectId`, `roleId` or `scope`.
 */
export function iamRefuseRevokeOfOtherSpelling(
  subjectId: string,
  held: Iterable<IamHeldGrant>,
  roleId: string,
  scope: string | undefined,
  subjects?: Iterable<readonly [string, Iterable<IamHeldGrant>]>,
): void {
  const reach = iamRevokeReach(held, roleId, scope)
  if (reach === 'roleId' || reach === 'scope') iamRefuseOtherSpelling(reach)
  if (reach !== 'none' || subjects === undefined) return
  const folded = iamFoldedId(subjectId)
  for (const [other, grants] of subjects) {
    if (other !== subjectId && iamFoldedId(other) === folded && iamRevokeReach(grants, roleId, scope) !== 'none') {
      iamRefuseOtherSpelling('subjectId')
    }
  }
}
