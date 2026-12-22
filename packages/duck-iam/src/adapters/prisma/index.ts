import { throwIamError } from '../../core/errors'
import type { AccessControl, IamAdapter, IamPrimitives, IamRequest } from '../../core/types'
import { parsePolicyRow, parseRoleRow, validatePolicy, validateRole } from '../../core/validate'
import { iamAssertNoAssignOptions } from '../../shared/assign-options'
import { iamAssertRoleExists, iamUnknownRoleError } from '../../shared/assignment-target'
import { iamAssertAttributesParam, iamNarrowAttributes } from '../../shared/attributes'
import { iamIsExactId, iamRefuseOtherSpelling } from '../../shared/exact-id'
import {
  iamAssertSavablePolicy,
  iamAssertSavableRole,
  iamNormalizePolicy,
  iamOmitNullishField,
  iamRoleWithoutInherit,
  iamUnreadablePolicy,
  iamUnreadableRole,
} from '../../shared/rows'
import { iamAssertAssignableScope } from '../../shared/scope'
import { iamAsRoleLiteral, iamAsScopeLiteral } from '../../shared/tenant-literals'

/** IamPrisma adapter integration types. Type-only namespace - zero bundle cost. */
export namespace IamPrisma {
  /** Row shape returned by `prisma.accessPolicy` queries. */
  export interface IPolicyRow {
    id: string
    name: string
    description: string | null
    version: number
    algorithm: string
    rules: unknown
    targets: unknown | null
  }

  /** Row shape returned by `prisma.accessRole` queries. */
  export interface IRoleRow {
    id: string
    name: string
    description: string | null
    permissions: unknown
    /** A `string[]` where the database has arrays, JSON where it has none. */
    inherits: unknown
    scope: string | null
    metadata: unknown | null
  }

  /** Row shape returned by `prisma.accessAssignment` queries. */
  export interface IAssignmentRow {
    subjectId: string
    roleId: string
    scope: string | null
  }

  /** Row shape returned by `prisma.accessSubjectAttr` queries. */
  export interface IAttrRow {
    subjectId: string
    data: unknown
  }

  /**
   * Shape of a Prisma model client keyed by a plain `id`, offering exactly the ops the adapter needs.
   * NOTE: `deleteMany`, not `delete`: `delete` throws `P2025` when nothing matches, and deletes are idempotent.
   * NOTE: methods, not function properties, because a generated client takes narrower arguments than these.
   * NOTE: the key in `upsert` may be `undefined`, because Prisma types it so.
   */
  export interface IModelOps<TRow> {
    findMany(args?: unknown): Promise<TRow[]>
    findUnique(args: { where: { id: string } }): Promise<TRow | null>
    upsert(args: {
      where: { id: string | undefined }
      create: Record<string, unknown>
      update: Record<string, unknown>
    }): Promise<TRow>
    deleteMany(args: { where: { id: string } }): Promise<{ count: number }>
  }

  /** Structural Prisma client shape, so `@prisma/client` is not a dependency; your client needs these models. */
  export interface ILike {
    accessPolicy: IModelOps<IPolicyRow>
    accessRole: IModelOps<IRoleRow>
    accessAssignment: {
      findMany(args: {
        where: { subjectId: string; roleId?: string; scope?: string | null }
        take?: number
      }): Promise<IAssignmentRow[]>
      create(args: { data: Record<string, unknown> }): Promise<IAssignmentRow>
      deleteMany(args: { where: Record<string, unknown> }): Promise<{ count: number }>
      updateMany(args: { where: Record<string, unknown>; data: Record<string, unknown> }): Promise<{ count: number }>
    }
    accessSubjectAttr: {
      findUnique(args: { where: { subjectId: string } }): Promise<IAttrRow | null>
      upsert(args: {
        where: { subjectId: string | undefined }
        create: Record<string, unknown>
        update: Record<string, unknown>
      }): Promise<IAttrRow>
    }
  }
}

/**
 * Is this Prisma's `P2002` (unique constraint failed)?
 * NOTE: `assignRole` reads then writes, so a concurrent identical grant can win; its `P2002` means the row exists.
 */
function isUniqueConstraintViolation(err: unknown): boolean {
  if (err === null || typeof err !== 'object') return false
  return Reflect.get(err, 'code') === 'P2002'
}

/**
 * Is this Prisma's `P2003` (foreign key constraint failed)?
 * Checks the code, not the locale-dependent message; `roleId` is the assignment model's only relation.
 */
function isForeignKeyViolation(err: unknown): boolean {
  if (err === null || typeof err !== 'object') return false
  return Reflect.get(err, 'code') === 'P2003'
}

/**
 * The parameter whose id an assignment row spells otherwise than `(subjectId, roleId, scope)`, or `undefined` for a
 * row of exactly that grant.
 * SECURITY: see {@link IamPrismaAdapter._findExact} for why a row of another spelling can come back. A column that
 * folds answers `editor` with a grant of `EDITOR`, and `org-1` with one at `ORG-1`, as it does for the subject.
 */
function grantSpelledOtherIn(
  row: IamPrisma.IAssignmentRow,
  subjectId: string,
  roleId: string,
  scope: string | null,
  scopeName: string,
): string | undefined {
  if (!iamIsExactId(row.subjectId, subjectId)) return 'subjectId'
  if (!iamIsExactId(row.roleId, roleId)) return 'roleId'
  return (row.scope ?? null) === scope ? undefined : scopeName
}

/**
 * Whether one of the rows is exactly the grant `(subjectId, roleId, scope)`, and the parameter that another row spells
 * otherwise, if one does. See {@link grantSpelledOtherIn}.
 */
function grantsOf(
  rows: readonly IamPrisma.IAssignmentRow[],
  subjectId: string,
  roleId: string,
  scope: string | null,
  scopeName: string,
): { readonly exact: boolean; readonly other: string | undefined } {
  let exact = false
  let other: string | undefined
  for (const row of rows) {
    const spelled = grantSpelledOtherIn(row, subjectId, roleId, scope, scopeName)
    if (spelled === undefined) exact = true
    else other ??= spelled
  }
  return { exact, other }
}

/**
 * Whether two assignment rows hold one grant as stored: the same subject, role and scope, as the rows hold them.
 * INFO: that is the grant's key, `@@unique([subjectId, roleId, scope])`, and in a table without it a copy of the grant
 * is the same grant.
 */
function isSameStoredGrant(a: IamPrisma.IAssignmentRow, b: IamPrisma.IAssignmentRow): boolean {
  return a.subjectId === b.subjectId && a.roleId === b.roleId && (a.scope ?? null) === (b.scope ?? null)
}

/**
 * Provenance columns for an upsert: `createdBy` on create, `updatedBy` on update.
 * Empty when no actor is named, so a table without the columns is untouched.
 */
function provenance(actor: string | undefined): {
  create: Record<string, string>
  update: Record<string, string>
} {
  if (actor === undefined) return { create: {}, update: {} }
  return { create: { createdBy: actor }, update: { updatedBy: actor } }
}

/**
 * Prisma-backed adapter; expects `accessPolicy`, `accessRole`, `accessAssignment`, `accessSubjectAttr` models.
 * SECURITY: a malformed policy or role row is warned about and throws.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @template TPrisma - Constrains the Prisma client shape.
 *
 * @example
 * ```ts
 * const engine = new IamEngine({ adapter: new IamPrismaAdapter(prisma) })
 *
 * await prisma.$transaction(async (tx) => {
 *   const scoped = new IamPrismaAdapter(prisma).withClient(tx)
 *   await scoped.createRole(role)
 * })
 * ```
 */
export class IamPrismaAdapter<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TPrisma extends IamPrisma.ILike = IamPrisma.ILike,
> implements IamAdapter.IAdapter<TAction, TResource, TRole, TScope>
{
  private _prisma: TPrisma

  /** @param prisma - A Prisma client or transaction handle with the {@link IamPrisma.ILike} models. */
  constructor(prisma: TPrisma) {
    this._prisma = prisma
  }

  /** Re-creates this adapter on `client`, e.g. the `tx` from `$transaction(async (tx) => ...)`. */
  withClient(client: unknown): IamPrismaAdapter<TAction, TResource, TRole, TScope, TPrisma> {
    return new IamPrismaAdapter<TAction, TResource, TRole, TScope, TPrisma>(client as TPrisma)
  }

  /** Lists every policy; throws if any policy row is unreadable. */
  async listPolicies(_opts?: IamAdapter.IReadOptions): Promise<AccessControl.IPolicy<TAction, TResource, TRole>[]> {
    const rows = await this._prisma.accessPolicy.findMany()
    const out: AccessControl.IPolicy<TAction, TResource, TRole>[] = []
    for (const row of rows) out.push(this._readPolicy(row))
    return out
  }

  /** Fetches a policy by ID, or `null` when absent. */
  async getPolicy(
    id: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<AccessControl.IPolicy<TAction, TResource, TRole> | null> {
    const row = await this._findExact(this._prisma.accessPolicy, id, 'skip')
    return row ? this._readPolicy(row) : null
  }

  /**
   * The row `findUnique` answers for `id`, when it holds exactly that id.
   * SECURITY: a column that compares without case or accents, as the `utf8mb4_unicode_ci` ones Prisma makes on MySQL
   * do, answers `ADMIN` with the row of `admin`. `'skip'` reads that row as none. `'refuse'` throws, for a write or a
   * delete, which would reach that row.
   */
  private async _findExact<TRow extends { readonly id: string }>(
    model: IamPrisma.IModelOps<TRow>,
    id: string,
    otherSpelling: 'skip' | 'refuse',
  ): Promise<TRow | null> {
    const row = await model.findUnique({ where: { id } })
    if (!row) return null
    if (iamIsExactId(row.id, id)) return row
    if (otherSpelling === 'refuse') iamRefuseOtherSpelling('id')
    return null
  }

  /**
   * Parses one policy row, or warns and throws naming it. See {@link iamUnreadablePolicy} for why policies are refused.
   * NOTE: `console.warn`, not an `onPolicyError` handler, because this adapter takes no options object.
   */
  private _readPolicy(row: IamPrisma.IPolicyRow): AccessControl.IPolicy<TAction, TResource, TRole> {
    const candidate = toPolicy(row)
    const policy = parsePolicyRow<TAction, TResource, TRole>(candidate)
    if (policy !== null) return policy
    const issues = validatePolicy(candidate)
      .issues.map((i) => i.message)
      .join('; ')
    console.warn(`[@gentleduck/iam:prisma] unreadable policy row "${row.id}": ${issues}`)
    throw iamUnreadablePolicy('prisma', row.id, issues)
  }

  /**
   * Upserts `data` by `id` through `model`, attaching provenance on create vs update.
   * Shared by {@link savePolicy} and {@link saveRole}; `setAttributes` keeps its own call; its create/update
   * payloads are not the same object (create also carries `subjectId`, which `where` already pins on update).
   * SECURITY: a row stored under another spelling of `id` is refused, since `upsert` would save over it.
   */
  private async _upsertRow(
    model: IamPrisma.IModelOps<{ readonly id: string }>,
    id: string,
    data: Record<string, unknown>,
    actor: string | undefined,
  ): Promise<void> {
    await this._findExact(model, id, 'refuse')
    const who = provenance(actor)
    await model.upsert({ where: { id }, create: { ...data, ...who.create }, update: { ...data, ...who.update } })
  }

  /** Upserts a policy; `opts.actor` fills `created_by` on create and `updated_by` on update. */
  async savePolicy(
    p: AccessControl.IPolicy<TAction, TResource, TRole>,
    opts?: IamAdapter.IActorOptions,
  ): Promise<void> {
    iamAssertSavablePolicy('prisma', p)
    await this._upsertRow(this._prisma.accessPolicy, p.id, fromPolicy(iamNormalizePolicy(p)), opts?.actor)
  }

  /**
   * Removes a policy by ID; a missing row is a no-op.
   * SECURITY: a policy stored under another spelling is refused, since the delete would remove it, and it may be the
   * deny. See {@link IamPrismaAdapter._findExact}.
   */
  async deletePolicy(id: string): Promise<void> {
    await this._findExact(this._prisma.accessPolicy, id, 'refuse')
    await this._prisma.accessPolicy.deleteMany({ where: { id } })
  }

  /** Lists every role; throws if any role row is unreadable. */
  async listRoles(_opts?: IamAdapter.IReadOptions): Promise<AccessControl.IRole<TAction, TResource, TRole, TScope>[]> {
    const rows = await this._prisma.accessRole.findMany()
    const out: AccessControl.IRole<TAction, TResource, TRole, TScope>[] = []
    for (const row of rows) out.push(this._readRole(row))
    return out
  }

  /** Parses one role row, or warns naming it and throws. See {@link iamUnreadableRole} for why it is not skipped. */
  private _readRole(row: IamPrisma.IRoleRow): AccessControl.IRole<TAction, TResource, TRole, TScope> {
    const candidate = toRole(row)
    const role = parseRoleRow<TAction, TResource, TRole, TScope>(candidate)
    if (role !== null) return role
    const issues = validateRole(candidate)
      .issues.map((i) => i.message)
      .join('; ')
    console.warn(`[@gentleduck/iam:prisma] unreadable role row "${row.id}": ${issues}`)
    throw iamUnreadableRole('prisma', row.id, issues)
  }

  /** Fetches a role by ID, or `null` when absent. Throws (via {@link iamUnreadableRole}) when the row is unreadable. */
  async getRole(
    id: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<AccessControl.IRole<TAction, TResource, TRole, TScope> | null> {
    const row = await this._findExact(this._prisma.accessRole, id, 'skip')
    return row ? this._readRole(row) : null
  }

  /** Upserts a role; `opts.actor` fills `created_by` on create and `updated_by` on update. */
  async saveRole(
    r: AccessControl.IRole<TAction, TResource, TRole, TScope>,
    opts?: IamAdapter.IActorOptions,
  ): Promise<void> {
    iamAssertSavableRole('prisma', r)
    await this._upsertRow(this._prisma.accessRole, r.id, fromRole(r), opts?.actor)
  }

  /**
   * Removes a role by ID, with its grants and every `inherits` edge pointing at it; a missing row is a no-op.
   * SECURITY: an orphan grant or edge re-attaches to a role recreated under the same id. The grants are deleted here,
   * not left to `onDelete: Cascade`, which a database without the key never runs. They go first, so a failed role
   * delete leaves the role without holders rather than grants without a role, and again after the role, so a grant
   * stored meanwhile goes as well. One stored later finds the role gone: see `assignRole`.
   * WARN: inside a transaction of yours, another connection sees the role until it commits, so without the key a grant
   * stored meanwhile can outlive it. Delete roles outside one there.
   * SECURITY: a role stored under another spelling is refused. The deletes would take it and its grants, and the sweep
   * below, which compares ids exactly, would leave the edges that name it.
   */
  async deleteRole(id: string): Promise<void> {
    await this._findExact(this._prisma.accessRole, id, 'refuse')
    await this._prisma.accessAssignment.deleteMany({ where: { roleId: id } })
    await this._prisma.accessRole.deleteMany({ where: { id } })
    await this._prisma.accessAssignment.deleteMany({ where: { roleId: id } })
    for (const row of await this._prisma.accessRole.findMany()) {
      const role = this._readRole(row)
      const stripped = iamRoleWithoutInherit(role, id)
      if (stripped === null) continue
      const data = fromRole(stripped)
      await this._prisma.accessRole.upsert({ create: data, update: data, where: { id: stripped.id } })
    }
  }

  /**
   * Deduplicated IDs of the subject's *unscoped* roles; scoped ones come from `getSubjectScopedRoles`.
   * SECURITY: rows of another spelling are skipped. See {@link IamPrismaAdapter._findExact}.
   */
  async getSubjectRoles(subjectId: string, _opts?: IamAdapter.IReadOptions): Promise<TRole[]> {
    const rows = await this._prisma.accessAssignment.findMany({
      where: { subjectId, scope: null },
    })
    const roles = new Set<TRole>()
    for (const r of rows) {
      if (iamIsExactId(r.subjectId, subjectId)) roles.add(iamAsRoleLiteral<TRole>(r.roleId))
    }
    return [...roles]
  }

  /** The subject's scoped assignments as `(role, scope)` pairs; unscoped rows and other spellings are excluded. */
  async getSubjectScopedRoles(
    subjectId: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<IamRequest.IScopedRole<TRole, TScope>[]> {
    const rows = await this._prisma.accessAssignment.findMany({
      where: { subjectId },
    })
    // Narrow per row, not with a `filter` predicate the mapper cannot see, so a `null` never passes as a scope.
    const out: IamRequest.IScopedRole<TRole, TScope>[] = []
    for (const r of rows) {
      if (r.scope === null || r.scope === undefined || !iamIsExactId(r.subjectId, subjectId)) continue
      out.push({ role: iamAsRoleLiteral<TRole>(r.roleId), scope: iamAsScopeLiteral<TScope>(r.scope) })
    }
    return out
  }

  /**
   * Grants a role, optionally scoped; a repeat grant is a no-op. Only `opts.actor` is supported.
   * An unknown role is refused by the `AccessAssignment.role` FK and reported with the shared unknown-role error.
   */
  async assignRole(subjectId: string, roleId: TRole, scope?: TScope, opts?: IamAdapter.IAssignOptions): Promise<void> {
    iamAssertAssignableScope('prisma', scope)
    iamAssertNoAssignOptions('prisma', opts)
    // `relationMode = "prisma"` checks no foreign key on a create, so the role is looked up first, also before a stored
    // grant counts as done: one left by a deleted role is not a grant.
    iamAssertRoleExists('prisma', await this._roleIsStored(roleId))
    // Read-then-write, not `upsert`: `upsert` cannot address a composite key with a `NULL` part.
    // WARN: the read is not atomic; racing unscoped grants need the `NULLS NOT DISTINCT` index from `schema.prisma`.
    const existing = await this._prisma.accessAssignment.findMany({
      take: 1,
      where: { roleId, scope: scope ?? null, subjectId },
    })
    // A grant of another spelling is not this one. Where the key folds, the create collides with it and is skipped.
    if (grantsOf(existing, subjectId, roleId, scope ?? null, 'scope').exact) return
    try {
      await this._prisma.accessAssignment.create({
        data: { roleId, scope: scope ?? null, subjectId, ...provenance(opts?.actor).create },
      })
    } catch (err) {
      // Unknown role: translate so the refusal reads the same on every adapter (driver error kept as `cause`).
      if (isForeignKeyViolation(err)) throw iamUnknownRoleError('prisma', err)
      // A racing writer inserted the same grant first; the row exists, so this is success.
      if (!isUniqueConstraintViolation(err)) throw err
    }
    // SECURITY: a role deleted between the lookup and the create leaves a grant without a role where no key refuses it,
    // and the grant goes to its holder again with a role created later under that id. Read after the create, the role
    // is either still stored, so its delete takes the grant with it, or gone, so the grants of it go here.
    if (await this._roleIsStored(roleId)) return
    await this._prisma.accessAssignment.deleteMany({ where: { roleId } })
    throw iamUnknownRoleError('prisma')
  }

  /** Whether a role is stored under exactly `id`. */
  private async _roleIsStored(id: string): Promise<boolean> {
    return (await this._findExact(this._prisma.accessRole, id, 'skip')) !== null
  }

  /** Removes the subject's assignment of `roleId`; with no `scope`, removes it in every scope. */
  async revokeRole(subjectId: string, roleId: TRole, scope?: TScope): Promise<void> {
    iamAssertAssignableScope('prisma', scope, 'lookup')
    await this._prisma.accessAssignment.deleteMany({
      where: { subjectId, roleId, ...(scope !== undefined ? { scope } : {}) },
    })
  }

  /**
   * Moves an assignment to another scope in place, keeping its row (`id`, `createdAt`).
   * SECURITY: only a grant of exactly this subject, role and scope moves. A grant of another spelling of any of them at
   * either scope is refused, since the delete and the update below would reach it. See
   * {@link IamPrismaAdapter._findExact}.
   * @returns `false` when no row of exactly `(subjectId, roleId, fromScope)` exists.
   */
  async updateAssignmentScope(
    subjectId: string,
    roleId: TRole,
    fromScope?: TScope,
    toScope?: TScope,
    actor?: string,
  ): Promise<boolean> {
    iamAssertAssignableScope('prisma', fromScope, 'lookup')
    iamAssertAssignableScope('prisma', toScope)
    const from = fromScope ?? null
    const to = toScope ?? null
    // Confirm the source row exists first, or a stale `fromScope` would delete the grant being moved onto.
    const sourceRows = await this._prisma.accessAssignment.findMany({ where: { subjectId, roleId, scope: from } })
    const sources = grantsOf(sourceRows, subjectId, roleId, from, 'fromScope')
    if (!sources.exact) return false
    if (sources.other !== undefined) iamRefuseOtherSpelling(sources.other)
    // Drop any existing target row so the update does not violate the unique index.
    // NOTE: scopes compare in JS; `NOT: { scope: from }` evaluates to `NULL` for a global target in SQL.
    const targetRows =
      from === to
        ? sourceRows
        : await this._prisma.accessAssignment.findMany({ where: { subjectId, roleId, scope: to } })
    // SECURITY: a column that ignores case, as `citext` or the MySQL tables Prisma makes do, answers a move from `org-1`
    // to `ORG-1` with the source row at the target too. The delete would remove the grant being moved, and the update
    // below would then find nothing. So the target rows are told from the source rows by the grant each one stores.
    // When the target holds a source row, the column takes the two scopes for one, and nothing there is in the way.
    const isSource = (row: IamPrisma.IAssignmentRow): boolean => sourceRows.some((s) => isSameStoredGrant(s, row))
    const targets = grantsOf(
      targetRows.filter((row) => !isSource(row)),
      subjectId,
      roleId,
      to,
      'toScope',
    )
    if (targets.other !== undefined) iamRefuseOtherSpelling(targets.other)
    if (!targetRows.some(isSource)) {
      await this._prisma.accessAssignment.deleteMany({
        where: { subjectId, roleId, scope: to },
      })
    }
    const result = await this._prisma.accessAssignment.updateMany({
      where: { subjectId, roleId, scope: fromScope ?? null },
      data: { scope: toScope ?? null, ...provenance(actor).update },
    })
    return result.count > 0
  }

  /**
   * The subject's attribute bag, or `{}` when none is stored.
   * SECURITY: a corrupt bag throws, so the engine fails closed.
   */
  async getSubjectAttributes(subjectId: string, _opts?: IamAdapter.IReadOptions): Promise<IamPrimitives.Attributes> {
    const stored = await this._readStoredAttributes(subjectId)
    if (!stored.ok) {
      throwIamError('IAM_ATTRIBUTES_CORRUPT', { adapter: 'prisma', subjectId, reason: 'not-object' })
    }
    return stored.attrs
  }

  /**
   * Reads and narrows the stored bag: a failed query rejects, a corrupt row resolves `{ ok: false }`.
   * SECURITY: a bag stored under another spelling throws. Read as none, it would no longer meet the deny that tests it,
   * and a write would land on it. See {@link IamPrismaAdapter._findExact}.
   * WARN: until the columns compare exactly, that denies this subject every check, RBAC-only ones too, and refuses its
   * own writes, and another user can cause it by storing a bag under such a spelling.
   */
  private async _readStoredAttributes(
    subjectId: string,
  ): Promise<
    { readonly ok: true; readonly attrs: IamPrimitives.Attributes } | { readonly ok: false; readonly got: string }
  > {
    const row = await this._prisma.accessSubjectAttr.findUnique({
      where: { subjectId },
    })
    if (!row) return { ok: true, attrs: {} }
    if (!iamIsExactId(row.subjectId, subjectId)) iamRefuseOtherSpelling('subjectId')
    const data = row.data
    // `iamNarrowAttributes` builds a fresh object, so the Prisma-managed one is never shared.
    const attrs = iamNarrowAttributes(data)
    if (attrs === null) {
      return { ok: false, got: data === null ? 'null' : Array.isArray(data) ? 'array' : typeof data }
    }
    return { ok: true, attrs }
  }

  /** Shallow-merges `attrs` into the subject's stored bag (upsert); a corrupt stored bag is warned and replaced. */
  async setSubjectAttributes(
    subjectId: string,
    attrs: IamPrimitives.Attributes,
    opts?: IamAdapter.IActorOptions,
  ): Promise<void> {
    // Refuse a non-object `attrs`, which would spread into per-character keys.
    iamAssertAttributesParam('prisma', subjectId, attrs)
    // Only a corrupt bag is overwritten; a failed read propagates instead of replacing the bag.
    const stored = await this._readStoredAttributes(subjectId)
    if (!stored.ok) {
      console.warn(
        `[@gentleduck/iam:prisma] existing attributes for "${subjectId}" are corrupt ` +
          `(expected a JSON object of scalar values, got ${stored.got}); overwriting with the attributes in this call`,
      )
    }
    const existing = stored.ok ? stored.attrs : {}
    const merged = { ...existing, ...attrs }
    const who = provenance(opts?.actor)
    await this._prisma.accessSubjectAttr.upsert({
      where: { subjectId },
      create: { subjectId, data: merged, ...who.create },
      update: { data: merged, ...who.update },
    })
  }
}

/**
 * Reshapes a {@link IamPrisma.IPolicyRow} into an unchecked policy candidate for `parsePolicyRow`.
 * NOTE: not typed `IPolicy`, because the columns hold whatever was written and nothing here checks them.
 */
function toPolicy(row: IamPrisma.IPolicyRow): Record<string, unknown> {
  return {
    id: row.id,
    name: row.name,
    ...iamOmitNullishField('description', row.description),
    version: row.version,
    algorithm: row.algorithm,
    rules: row.rules,
    ...iamOmitNullishField('targets', row.targets),
  }
}

/** Converts a {@link AccessControl.IPolicy} domain object into a flat record suitable for Prisma create/update. */
function fromPolicy(p: AccessControl.IPolicy): Record<string, unknown> {
  return {
    id: p.id,
    name: p.name,
    description: p.description ?? null,
    version: p.version ?? 1,
    algorithm: p.algorithm,
    rules: p.rules,
    targets: p.targets ?? null,
  }
}

/** Role candidate, on the same terms as {@link toPolicy} - unchecked, and typed to say so. */
function toRole(row: IamPrisma.IRoleRow): Record<string, unknown> {
  // Omit absent columns instead of writing `undefined`, so every adapter reads a role back with the same keys.
  // An empty `inherits` counts as absent too, matching drizzle and `RoleBuilder.build()`.
  const inherits = row.inherits
  return {
    id: row.id,
    name: row.name,
    ...iamOmitNullishField('description', row.description),
    permissions: row.permissions,
    // Any other value, even a non-array, passes through so `parseRoleRow` refuses a corrupt column.
    ...(inherits === null || inherits === undefined || (Array.isArray(inherits) && inherits.length === 0)
      ? {}
      : { inherits }),
    ...iamOmitNullishField('scope', row.scope),
    ...iamOmitNullishField('metadata', row.metadata),
  }
}

/** Converts a {@link AccessControl.IRole} domain object into a flat record suitable for Prisma create/update. */
function fromRole(r: AccessControl.IRole): Record<string, unknown> {
  return {
    id: r.id,
    name: r.name,
    description: r.description ?? null,
    permissions: r.permissions,
    inherits: r.inherits ?? [],
    scope: r.scope ?? null,
    metadata: r.metadata ?? null,
  }
}

/** Factory around {@link IamPrismaAdapter}, for callers who prefer functions to `new`. */
export function iamPrismaAdapter(...args: ConstructorParameters<typeof IamPrismaAdapter>): IamPrismaAdapter {
  return new IamPrismaAdapter(...args)
}
