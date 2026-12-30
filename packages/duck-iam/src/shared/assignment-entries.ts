import type { IamRequest } from '../core/types'

/** A subject's unscoped (global) role IDs from their raw assignment entries, deduplicated. */
export function iamUnscopedRoleIds<TRole extends string>(
  entries: readonly { role: TRole; scope?: unknown }[],
): TRole[] {
  return [...new Set(entries.filter((e) => e.scope == null).map((e) => e.role))]
}

/** A subject's scoped `(role, scope)` assignment entries only, from their raw assignment list. */
export function iamScopedRoleEntries<TRole extends string, TScope extends string>(
  entries: readonly { role: TRole; scope?: TScope }[],
): IamRequest.IScopedRole<TRole, TScope>[] {
  const hasScope = (e: { role: TRole; scope?: TScope }): e is { role: TRole; scope: TScope } => e.scope != null
  return entries.filter(hasScope).map((e) => ({ role: e.role, scope: e.scope }))
}

/** Adds `(roleId, scope)` to `entries` in place, unless that exact pair is already present. */
export function iamAddAssignmentIfAbsent<TRole extends string, TScope extends string>(
  entries: { role: TRole; scope?: TScope }[],
  roleId: TRole,
  scope?: TScope,
): void {
  if (!entries.some((e) => e.role === roleId && e.scope === scope)) entries.push({ role: roleId, scope })
}

/**
 * `entries` with every `(roleId, scope)` match removed; omitting `scope` removes every assignment for the role.
 * `roleId` takes a plain `string` (not `TRole`) so {@link iamPruneRoleAssignments} can share this without a cast.
 */
export function iamFilterOutRoleAssignment<TRole extends string, TScope extends string>(
  entries: readonly { role: TRole; scope?: TScope }[],
  roleId: string,
  scope: TScope | undefined,
): { role: TRole; scope?: TScope }[] {
  return scope === undefined
    ? entries.filter((e) => e.role !== roleId)
    : entries.filter((e) => !(e.role === roleId && e.scope === scope))
}

/** `entries` with every assignment of `roleId` removed, or `null` when none were present (nothing to write back). */
export function iamPruneRoleAssignments<TRole extends string, TScope extends string>(
  entries: readonly { role: TRole; scope?: TScope }[],
  roleId: string,
): { role: TRole; scope?: TScope }[] | null {
  const kept = iamFilterOutRoleAssignment(entries, roleId, undefined)
  return kept.length === entries.length ? null : kept
}

/**
 * `id` as a store that ignores case, accents and trailing spaces may compare it, as MySQL's default collations and a
 * `citext` or `collate nocase` column do: its NFKD form with the marks dropped, in lower case, with no trailing spaces.
 */
export function iamFoldedId(id: string): string {
  return id.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase().replace(/ +$/u, '')
}

/** What a batch refused as not atomic says to do. */
export const IAM_NOT_ATOMIC_CONSTRAINT =
  'one subject, many roles: run the batch in withTransaction, or make one call per role'

/**
 * The subject, as the row that shows it names it, that `rows` give more than one role, the only case where writes made
 * one after another can let a check between them allow what neither end allows; `undefined` when there is none.
 * SECURITY: subjects are told apart by {@link iamFoldedId}, as a store may take `alice` and `ALICE` for one. Two ids it
 * cannot tell apart from one count as one subject, which refuses more, never less.
 */
export function iamSubjectWithManyRoles(
  rows: readonly { readonly subjectId: string; readonly roleId: string }[],
): string | undefined {
  const roleOf = new Map<string, string>()
  for (const { roleId, subjectId } of rows) {
    const key = iamFoldedId(subjectId)
    const seen = roleOf.get(key)
    if (seen !== undefined && seen !== roleId) return subjectId
    roleOf.set(key, roleId)
  }
  return undefined
}
