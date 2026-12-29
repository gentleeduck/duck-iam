import { fail, type IamError, throwIamValidationFailed } from '../core/errors'
import type { AccessControl } from '../core/types'
import type { IamValidate } from '../core/validate'
import { validatePolicy, validateRole } from '../core/validate'
import { iamCopyLossIssue, iamCopyRow, iamUnwritableAsJson } from './row-copy'
import { assertStorableRow } from './storable'

export { iamCloneRow } from './row-copy'

/**
 * Throws on any error-level issue, so every adapter refuses a malformed row at write time.
 * NOTE: the read-path checks stay; they catch rows that reached the store another way (a migration, a hand edit).
 */
function assertValid(kind: 'policy' | 'role', issues: readonly IamValidate.IIssue[]): void {
  if (issues.some((issue) => issue.type === 'error')) throwIamValidationFailed(kind, issues)
}

/**
 * Refuses a policy the read path could not read back.
 *
 * @param adapter - Adapter name, kept for parity with this package's other adapter-boundary guards;
 *   `IAM_VALIDATION_FAILED` does not carry it.
 * @param policy  - The policy as the caller passed it, or the copy that is stored; `unknown` because it checks untrusted
 *   input.
 * @throws When {@link validatePolicy} reports any error-level issue, or the row holds a value a store would refuse or
 *   keep as another ({@link assertStorableRow}).
 */
export function iamAssertSavablePolicy(adapter: string, policy: unknown): void {
  void adapter
  assertValid('policy', validatePolicy(policy).issues)
  assertStorableRow('policy', policy)
}

/**
 * Refuses a role the read path could not read back.
 *
 * @param adapter - Adapter name, kept for parity with this package's other adapter-boundary guards;
 *   `IAM_VALIDATION_FAILED` does not carry it.
 * @param role    - The role as the caller passed it, or the copy that is stored; `unknown` because it checks untrusted
 *   input.
 * @throws When {@link validateRole} reports any error-level issue, or the row holds a value a store would refuse or
 *   keep as another ({@link assertStorableRow}).
 */
export function iamAssertSavableRole(adapter: string, role: unknown): void {
  void adapter
  assertValid('role', validateRole(role).issues)
  assertStorableRow('role', role)
}

/**
 * Refuses a copy that lost a key its row shows: see {@link iamCopyLossIssue}.
 * @throws `IAM_VALIDATION_FAILED`, with the issue `INVALID_TYPE` at the first key the copy lost, or `LIMIT_EXCEEDED`
 *   where the walk stopped for a row nested deeper than it goes.
 */
export function iamAssertCopyKept(kind: 'policy' | 'role', row: unknown, copy: unknown): void {
  const lost = iamCopyLossIssue(row, copy)
  if (lost !== null) throwIamValidationFailed(kind, [lost])
}

/**
 * Refuses a copy JSON cannot write: see {@link iamUnwritableAsJson}.
 * @throws `IAM_VALIDATION_FAILED`, with the issue `INVALID_TYPE` at the first value JSON cannot write.
 */
function assertWritesAsJson(kind: 'policy' | 'role', copy: unknown): void {
  const issue = iamUnwritableAsJson(copy)
  if (issue !== null) throwIamValidationFailed(kind, [issue])
}

/**
 * The copy of `policy` an adapter stores or sends, checked as {@link iamAssertSavablePolicy} checks a policy.
 * SECURITY: check the copy and store that same copy. 6.0.0 checked the policy it was given and stored a copy, which
 * holds only own enumerable data, so a condition written with getters passed and was stored as `{}`: no condition.
 * NOTE: a copy JSON cannot write, such as one with a `bigint` in `metadata`, is refused on every adapter. Five of the
 * six write the row as JSON, where `JSON.stringify` threw a `TypeError` with no code, and memory refuses the same
 * rows so that it stores what they store.
 * @throws When the policy, or its copy, has an error-level issue, no copy can be made of it, the copy lost a key the
 *   policy shows, or JSON cannot write the copy.
 */
export function iamSavablePolicyCopy<TAction extends string, TResource extends string, TRole extends string>(
  adapter: string,
  policy: AccessControl.IPolicy<TAction, TResource, TRole>,
): AccessControl.IPolicy<TAction, TResource, TRole> {
  // First as given, so a value no copy can be made of, such as a function, is refused with the validator's issue.
  iamAssertSavablePolicy(adapter, policy)
  const copy = iamNormalizePolicy(policy)
  iamAssertCopyKept('policy', policy, copy)
  iamAssertSavablePolicy(adapter, copy)
  assertWritesAsJson('policy', copy)
  return copy
}

/** The copy of `role` an adapter stores or sends, checked as {@link iamSavablePolicyCopy} checks a policy. */
export function iamSavableRoleCopy<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(
  adapter: string,
  role: AccessControl.IRole<TAction, TResource, TRole, TScope>,
): AccessControl.IRole<TAction, TResource, TRole, TScope> {
  iamAssertSavableRole(adapter, role)
  const copy = iamRoleCopy(role)
  iamAssertCopyKept('role', role, copy)
  iamAssertSavableRole(adapter, copy)
  assertWritesAsJson('role', copy)
  return copy
}

/**
 * A copy of `role` for a store to keep.
 * @throws `IAM_VALIDATION_FAILED`, with the issue `INVALID_TYPE` at the first value no copy can be made of, such as a
 *   function or a `Proxy`. See {@link iamCopyRow}.
 */
export function iamRoleCopy<TRole>(role: TRole): TRole {
  return iamCopyRow(role, (issue) => throwIamValidationFailed('role', [issue]))
}

/** Spreads `{ [key]: value }` into a row candidate, unless `value` is a SQL/Prisma NULL or an absent column. */
export function iamOmitNullishField(key: string, value: unknown): Record<string, unknown> {
  return value === null || value === undefined ? {} : { [key]: value }
}

/**
 * Copy of the policy in the one shape every adapter round-trips: `version` defaults to `1` (the SQL default),
 * absent optional keys stay absent (not `undefined`), and fields outside {@link AccessControl.IPolicy} are dropped.
 * @throws `IAM_VALIDATION_FAILED`, with the issue `INVALID_TYPE` at the first value no copy can be made of, such as a
 *   function or a `Proxy`. See {@link iamCopyRow}.
 */
export function iamNormalizePolicy<TAction extends string, TResource extends string, TRole extends string>(
  policy: AccessControl.IPolicy<TAction, TResource, TRole>,
): AccessControl.IPolicy<TAction, TResource, TRole> {
  const src = iamCopyRow(policy, (issue) => throwIamValidationFailed('policy', [issue]))
  return {
    id: src.id,
    name: src.name,
    ...(src.description === undefined ? {} : { description: src.description }),
    version: src.version ?? 1,
    algorithm: src.algorithm,
    rules: src.rules,
    ...(src.targets === undefined ? {} : { targets: src.targets }),
  }
}

/**
 * The error every adapter raises for a policy row it cannot read; the row is never skipped.
 * SECURITY: fails closed; a dropped policy may be the deny.
 */
export function iamUnreadablePolicy(adapter: string, id: string, detail: string): IamError {
  return fail('IAM_UNREADABLE_POLICY', { adapter, policyId: id, detail })
}

/**
 * The same, for a role row. A role's `permissions` only grant, but the role *id* is also what a deny selects on -
 * `policy.targets.roles`, and `subject.roles contains "x"` in a rule condition. Dropping the definition drops the
 * id out of `resolveEffectiveRoles`, so those denies stop applying while grants from the subject's other roles
 * stand: the verdict moves from deny to allow.
 * SECURITY: the witnesses this used to rely on do not cover that. `reportUnreachableRoleTargets` sees
 * `targets.roles` only, and `reportUndefinedAssignedRole` fires only when the subject holds the id *directly* -
 * neither says anything when the id was reached through `inherits` and the deny is written as a condition.
 */
export function iamUnreadableRole(adapter: string, id: string, detail: string): IamError {
  return fail('IAM_UNREADABLE_ROLE', { adapter, roleId: id, detail })
}

/**
 * The role rewritten without the `inherits` entries naming `deletedId`, or `null` when it never named it.
 * `keptAs` gives an id as the store keeps it, so an edge and the deleted id are compared in that form.
 * SECURITY: an orphan edge re-attaches if the id is recreated, exactly as an orphan grant would.
 */
export function iamRoleWithoutInherit<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(
  role: AccessControl.IRole<TAction, TResource, TRole, TScope>,
  deletedId: string,
  keptAs: (id: string) => string = (id) => id,
): AccessControl.IRole<TAction, TResource, TRole, TScope> | null {
  const inherits = role.inherits
  const gone = keptAs(deletedId)
  if (!Array.isArray(inherits) || !inherits.some((parent) => keptAs(parent) === gone)) return null
  const kept = inherits.filter((parent) => keptAs(parent) !== gone)
  const { inherits: _dropped, ...rest } = role
  // An absent `inherits` is how every writer spells "inherits nothing"; an empty array is not the same row.
  return kept.length === 0 ? rest : { ...rest, inherits: kept }
}

/**
 * The first key `text` gives twice in one object, decoded, or `null` when none is. `text` must be JSON that
 * `JSON.parse` has read, so this only finds keys and never checks the syntax.
 * SECURITY: `JSON.parse` keeps the later of two equal keys with no word, so a stored row a hand edit or a foreign writer
 * gave a key twice read as its last copy: a grant appended below a subject's suspension lifted it, and the next write
 * erased the lost one. A store refuses such a row as it refuses one it cannot parse.
 * PERF: one pass over the text, with a set of keys for each object open at the time; run only where a row is read.
 */
export function iamDuplicateJsonKey(text: string): string | null {
  // One entry for each object or array open at the point reached: an object's keys so far, or `null` for an array.
  const open: (Set<string> | null)[] = []
  let atKey = false
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i)
    if (unit === 0x22) {
      const start = i
      let escaped = false
      for (i++; text.charCodeAt(i) !== 0x22; i++) {
        if (text.charCodeAt(i) === 0x5c) {
          escaped = true
          i++
        }
      }
      if (!atKey) continue
      atKey = false
      const keys = open[open.length - 1]
      if (keys === null || keys === undefined) continue
      const key = escaped ? (JSON.parse(text.slice(start, i + 1)) as string) : text.slice(start + 1, i)
      if (keys.has(key)) return key
      keys.add(key)
    } else if (unit === 0x7b) {
      open.push(new Set())
      atKey = true
    } else if (unit === 0x5b) {
      open.push(null)
    } else if (unit === 0x7d || unit === 0x5d) {
      open.pop()
    } else if (unit === 0x2c) {
      // A comma in an object comes before a key; in an array, before a value.
      atKey = open.length > 0 && open[open.length - 1] !== null
    }
  }
  return null
}

/** How a report names a key {@link iamDuplicateJsonKey} found: quoted, and cut at 200 characters. */
export function iamDuplicateKeyReport(key: string): string {
  const quoted = JSON.stringify(key)
  return `duplicate key ${quoted.length > 200 ? `${quoted.slice(0, 200)}...` : quoted}`
}
