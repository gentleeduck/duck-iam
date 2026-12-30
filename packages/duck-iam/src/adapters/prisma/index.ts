import { fail, throwIamError } from '../../core/errors'
import type { AccessControl, IamAdapter, IamPrimitives, IamRequest } from '../../core/types'
import { parsePolicyRow, parseRoleRow, validatePolicy, validateRole } from '../../core/validate'
import { iamAssertNoAssignOptions } from '../../shared/assign-options'
import { IAM_NOT_ATOMIC_CONSTRAINT, iamSubjectWithManyRoles } from '../../shared/assignment-entries'
import { iamAssertRoleExists, iamUnknownRoleError } from '../../shared/assignment-target'
import { iamAssertAttributesParam, iamNarrowAttributes, iamRepairableAttributes } from '../../shared/attributes'
import {
  iamIsExactId,
  iamIsSameStoredId,
  iamRefuseOtherSpelling,
  iamRefuseRevokeOfOtherSpelling,
} from '../../shared/exact-id'
import {
  iamOmitNullishField,
  iamRoleWithoutInherit,
  iamSavablePolicyCopy,
  iamSavableRoleCopy,
  iamUnreadablePolicy,
  iamUnreadableRole,
} from '../../shared/rows'
import { iamAssertAssignableScope } from '../../shared/scope'
import {
  iamAssertAttributeNumbersKept,
  iamAssertJsonNumbersKept,
  iamAssertMysqlJsonDepth,
  iamAssertPgGrantKeyFits,
  iamAssertPgKeyFits,
} from '../../shared/store-limits'
import { iamAsRoleLiteral, iamAsScopeLiteral } from '../../shared/tenant-literals'
import { asKeptAsUtf8 } from '../../shared/well-formed'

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
    /**
     * NOTE: `updateMany` is optional, so a client of your own without it still fits. `deleteRole` takes the `inherits`
     * edges away with it, and without it rejects before it deletes anything. Every Prisma client has it.
     */
    accessRole: IModelOps<IRoleRow> & {
      updateMany?(args: { where: Record<string, unknown>; data: Record<string, unknown> }): Promise<{ count: number }>
    }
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
 * NOTE: `assignRole` reads then writes, so a concurrent grant can win. Its `P2002` means a row is in the way, which is
 * this grant only when a read finds it exactly; where the key folds it can be another spelling.
 */
/** The fields of a policy or a role that go to a `Json` column, on MySQL `inherits` too. */
function jsonFieldsOf(kind: 'policy' | 'role'): readonly string[] {
  return kind === 'policy' ? ['rules', 'targets'] : ['permissions', 'inherits', 'metadata']
}

/**
 * Refuses a number in a row's `Json` fields that Prisma's query engine would write as another, on every provider: it
 * parses the request before any database. See `iamAssertJsonNumbersKept`.
 */
function assertJsonNumbersKept(kind: 'policy' | 'role', row: object): void {
  iamAssertJsonNumbersKept(kind, row, jsonFieldsOf(kind), "Prisma's query engine")
}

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
 * How a grant row's ids are matched to the asked ones. `'exact'`, for a read and a grant, wants the very ids.
 * `'as-kept'`, for a scope move, also takes them as a store that keeps text as UTF-8 keeps them, since the move's
 * writes reach those rows: see {@link iamIsSameStoredId}.
 */
type GrantMatch = 'exact' | 'as-kept'

/**
 * The parameter whose id an assignment row spells otherwise than `(subjectId, roleId, scope)`, or `undefined` for a
 * row of exactly that grant, or with `'as-kept'` of that grant as the store keeps it.
 * SECURITY: see {@link IamPrismaAdapter._findExact} for why a row of another spelling can come back. A column that
 * folds answers `editor` with a grant of `EDITOR`, and `org-1` with one at `ORG-1`, as it does for the subject.
 */
function grantSpelledOtherIn(
  row: IamPrisma.IAssignmentRow,
  subjectId: string,
  roleId: string,
  scope: string | null,
  scopeName: string,
  match: GrantMatch = 'exact',
): string | undefined {
  const same = match === 'as-kept' ? iamIsSameStoredId : iamIsExactId
  if (!same(row.subjectId, subjectId)) return 'subjectId'
  if (!same(row.roleId, roleId)) return 'roleId'
  const stored = row.scope ?? null
  if (stored === scope) return undefined
  return match === 'as-kept' && stored !== null && scope !== null && iamIsSameStoredId(stored, scope)
    ? undefined
    : scopeName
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
  match: GrantMatch = 'exact',
): { readonly exact: boolean; readonly other: string | undefined } {
  let exact = false
  let other: string | undefined
  for (const row of rows) {
    const spelled = grantSpelledOtherIn(row, subjectId, roleId, scope, scopeName, match)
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

/** How many times the inherits rewrite writes one role row back before it gives up on a row that keeps changing. */
const REWRITE_TRIES = 5

/** The role model of a client that has the `updateMany` the inherits rewrite writes with. */
type RolesWithUpdateMany = Required<IamPrisma.ILike['accessRole']>

/** Whether the client's role model has `updateMany`, which {@link IamPrisma.ILike} leaves optional. */
function hasUpdateMany(roles: IamPrisma.ILike['accessRole']): roles is RolesWithUpdateMany {
  return typeof roles.updateMany === 'function'
}

/** The `updatedAt` Prisma sets on each write of a row, or `undefined` for a model without one. */
function updatedAtOf(row: IamPrisma.IRoleRow): Date | undefined {
  const at: unknown = Reflect.get(row, 'updatedAt')
  return at instanceof Date ? at : undefined
}

/**
 * Whether role row `now` still holds the `inherits` of `read`, and with `byUpdatedAt` its `updatedAt` too.
 * INFO: the rows hold the JSON Prisma decoded, a string array once `_readRole` has passed `read`.
 */
function isSameStoredInherits(now: IamPrisma.IRoleRow, read: IamPrisma.IRoleRow, byUpdatedAt: boolean): boolean {
  if (JSON.stringify(now.inherits) !== JSON.stringify(read.inherits)) return false
  return !byUpdatedAt || updatedAtOf(now)?.getTime() === updatedAtOf(read)?.getTime()
}

/**
 * Warns that role `rowId` may still inherit the deleted `deletedId`, and returns the error `deleteRole` rejects with.
 * NOTE: `console.warn`, as for an unreadable row, because this adapter takes no options object.
 */
function unfinishedRewrite(rowId: string, deletedId: string, warning: string, error: string): Error {
  console.warn(
    `[@gentleduck/iam:prisma] unfinished sweep "roles:${deletedId}": the role was deleted but role "${rowId}" ${warning}`,
  )
  return new Error(`IamPrismaAdapter: role "${rowId}" ${error}`)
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
 * // Writes go through `engine.admin`, which clears the engine's caches, or a check reads the old role for cacheTTL.
 * const pending = await prisma.$transaction(async (tx) => {
 *   const perms = engine.withTransaction(tx)
 *   await perms.admin.saveRole(role)
 *   return perms.pending
 * })
 * await pending.flush() // invalidate and broadcast only after the commit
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

  /**
   * The provider the client was generated for, from Prisma's own `_activeProvider`, which a transaction client and an
   * extended one pass through. `undefined` when the client does not say.
   */
  private _provider(): unknown {
    return (this._prisma as { _activeProvider?: unknown })._activeProvider
  }

  /**
   * Throws, as `savePolicy`, `saveRole`, `deletePolicy` or `deleteRole` would, for an id this adapter cannot write:
   * see {@link IamPrismaAdapter.assertWritableRow}. `engine.admin.import` asks it of every id before its first write.
   */
  assertWritableId(_kind: 'policy' | 'role', id: string): void {
    this._assertFits('id', id, true)
  }

  /**
   * Throws, as `savePolicy` or `saveRole` would, for a row this adapter's tables cannot keep. On MySQL, where every
   * Prisma `String` is `varchar(191)`, that is an id, name, description, role scope or `opts.actor` over 191
   * characters, or a `Json` field nested deeper than MySQL keeps; on Postgres and CockroachDB, an id or a role scope
   * (`@@index([scope])`) over the bytes a btree key holds. A provider the client does not name gets the MySQL limits.
   * `engine.admin.import` asks it of every row before its first write, with the import's actor.
   */
  assertWritableRow(
    kind: 'policy' | 'role',
    row: AccessControl.IPolicy<TAction, TResource, TRole> | AccessControl.IRole<TAction, TResource, TRole, TScope>,
    opts?: IamAdapter.IActorOptions,
  ): void {
    this._assertFits('id', row.id, true)
    this._assertFits('name', row.name, false)
    if (typeof row.description === 'string') this._assertFits('description', row.description, false)
    const scope: unknown = kind === 'role' ? Reflect.get(row, 'scope') : undefined
    if (typeof scope === 'string') this._assertFits('scope', scope, true)
    if (opts?.actor !== undefined) this._assertFits('actor', opts.actor, false)
    assertJsonNumbersKept(kind, row)
    if (!this._hasMysqlLimits()) return
    for (const field of jsonFieldsOf(kind)) {
      const value: unknown = Reflect.get(row, field)
      if (value !== undefined) iamAssertMysqlJsonDepth(kind, field, value)
    }
  }

  /** Whether the client's provider keeps an index entry to a Postgres btree's size: Postgres and CockroachDB. */
  private _keepsPgKeys(): boolean {
    const provider = this._provider()
    return provider === 'postgresql' || provider === 'cockroachdb'
  }

  /** Whether the client's provider may be MySQL, or one with tighter limits: any provider but these three. */
  private _hasMysqlLimits(): boolean {
    const provider = this._provider()
    return provider !== 'sqlite' && provider !== 'postgresql' && provider !== 'cockroachdb'
  }

  /**
   * The column-size check behind {@link IamPrismaAdapter.assertWritableRow}. `indexed` is true for a column with an
   * index, a primary key or `@@index`, which on Postgres holds a value to the bytes a btree key holds.
   */
  private _assertFits(name: string, value: string, indexed: boolean): void {
    if (!this._hasMysqlLimits()) {
      if (indexed && this._keepsPgKeys()) iamAssertPgKeyFits(name, value)
      return
    }
    // MySQL's utf8mb4 varchar counts characters, a JavaScript length UTF-16 code units, so a pair counts once.
    if (value.length <= 191) return
    const length = characterCount(value)
    if (length > 191) throwIamError('IAM_ENGINE_PARAM_INVALID', { name, reason: 'too-long', length })
  }

  /**
   * Refuses a grant's key and actor where the column cannot keep them, as {@link IamPrismaAdapter.assertWritableRow}
   * does a row's. SECURITY: on MySQL a longer value was cut to 191 characters, which could fold two grants into one or
   * move a ban to a shorter scope. On Postgres and CockroachDB `@@unique([subjectId, roleId, scope])` holds the three
   * ids in one index entry: each passed its own column's check, and the database refused the three together with a
   * raw 54000 a caller cannot tell from an outage. See {@link iamAssertPgGrantKeyFits}.
   */
  private _assertGrantFits(subjectId: string, roleId: string, scope: string | undefined, actor: string | undefined) {
    this._assertFits('subjectId', subjectId, true)
    this._assertFits('roleId', roleId, true)
    if (scope !== undefined) this._assertFits('scope', scope, true)
    if (actor !== undefined) this._assertFits('actor', actor, false)
    if (this._keepsPgKeys()) iamAssertPgGrantKeyFits(subjectId, roleId, scope)
  }

  /**
   * The first of `ids` stored under another spelling, as `editor` for `EDITOR` on a column that folds: the database
   * compares each, as `findUnique` does for a save. Two of `ids` that fold together are not found here, since nothing
   * of either is stored: the second save refuses its id, and only a transaction undoes the rows before it.
   * SECURITY: a save refuses an id while another spelling of it is stored, so an import that brought such an id stopped
   * at that save, with the rows before it written. `engine.admin.import` asks it before its first write.
   * PERF: one `findUnique` an id, on every provider, since a `citext` column folds on Postgres too.
   */
  async idsKeptAsOne(kind: 'policy' | 'role', ids: readonly string[]): Promise<IamAdapter.IIdsKeptAsOne | undefined> {
    const model: IamPrisma.IModelOps<{ readonly id: string }> =
      kind === 'policy' ? this._prisma.accessPolicy : this._prisma.accessRole
    for (const [index, id] of ids.entries()) {
      const row = await model.findUnique({ where: { id } })
      if (row !== null && !iamIsSameStoredId(row.id, id)) return { index, with: 'stored' }
    }
    return undefined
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
   * delete, which would reach that row. Half of a surrogate pair is not another spelling: the store keeps it as U+FFFD,
   * so for `'refuse'` the row kept as `r\uFFFD` is the row of `r\uD800` ({@link iamIsSameStoredId}). A read by such an
   * id still names no row.
   */
  private async _findExact<TRow extends { readonly id: string }>(
    model: IamPrisma.IModelOps<TRow>,
    id: string,
    otherSpelling: 'skip' | 'refuse',
  ): Promise<TRow | null> {
    const row = await model.findUnique({ where: { id } })
    if (!row) return null
    if (iamIsExactId(row.id, id)) return row
    if (otherSpelling === 'refuse') {
      if (iamIsSameStoredId(row.id, id)) return row
      iamRefuseOtherSpelling('id')
    }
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
    const row = iamSavablePolicyCopy('prisma', p)
    this.assertWritableRow('policy', row, opts)
    await this._upsertRow(this._prisma.accessPolicy, row.id, fromPolicy(row), opts?.actor)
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
    const row = iamSavableRoleCopy('prisma', r)
    this.assertWritableRow('role', row, opts)
    await this._upsertRow(this._prisma.accessRole, row.id, fromRole(row), opts?.actor)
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
   * SECURITY: a client without `accessRole.updateMany` is refused before anything is deleted. The sweep cannot write
   * without it, so the role and its grants would be gone while the roles that inherit it kept the edge.
   */
  async deleteRole(id: string): Promise<void> {
    const roles = this._prisma.accessRole
    if (!hasUpdateMany(roles)) {
      throw new Error(
        `IamPrismaAdapter: this client has no accessRole.updateMany, which deleteRole needs to take "${id}" out of the ` +
          'roles that inherit it. Nothing was deleted.',
      )
    }
    await this._findExact(roles, id, 'refuse')
    await this._prisma.accessAssignment.deleteMany({ where: { roleId: id } })
    await roles.deleteMany({ where: { id } })
    await this._prisma.accessAssignment.deleteMany({ where: { roleId: id } })
    await this._disinheritEverywhere(roles, id)
  }

  /**
   * Writes every role that inherits `deletedId` back without that edge. A row it cannot read or write does not stop the
   * others; the first error is thrown once they are done.
   */
  private async _disinheritEverywhere(roles: RolesWithUpdateMany, deletedId: string): Promise<void> {
    let failure: { error: unknown } | undefined
    for (const row of await roles.findMany()) {
      try {
        await this._disinherit(roles, row, deletedId)
      } catch (error) {
        failure ??= { error }
      }
    }
    if (failure !== undefined) throw failure.error
  }

  /**
   * Takes the edge to `deletedId` out of the `inherits` of role row `read`, only while the row still holds what was read.
   * SECURITY: the rows are read once for the whole rewrite. Up to 6.0.0 each was upserted whole as read, which undid
   * every field a `saveRole` made since had changed, a permission's scope or conditions included, and created again a
   * role deleted since.
   * Now `updateMany`, which creates no row, writes `inherits` alone, where it still holds what was read. A row that
   * changed is written from what it holds now, {@link REWRITE_TRIES} times at most.
   * NOTE: SQLite compares a `Json` column as the text it holds, so a row another writer spelled otherwise never equals
   * what was read from it. Such a row is compared by its `updatedAt` instead, so a write made meanwhile that leaves
   * `updatedAt` as it was is undone: a second save within the same millisecond, or a write in SQL that does not set it.
   */
  private async _disinherit(model: RolesWithUpdateMany, read: IamPrisma.IRoleRow, deletedId: string): Promise<void> {
    let row: IamPrisma.IRoleRow | null = read
    let byUpdatedAt = false
    for (let tries = 0; row !== null; tries++) {
      // The store found the role by the form it keeps, so an edge in either form names it.
      const stripped = iamRoleWithoutInherit(this._readRole(row), deletedId, asKeptAsUtf8)
      if (stripped === null) return
      if (tries === REWRITE_TRIES) {
        throw unfinishedRewrite(
          row.id,
          deletedId,
          `may still inherit it: that row changed before each of ${REWRITE_TRIES} writes. Call deleteRole again.`,
          `changed before each of ${REWRITE_TRIES} writes that would take away its inherits edge to "${deletedId}"`,
        )
      }
      const held = byUpdatedAt ? { updatedAt: updatedAtOf(row) } : { inherits: { equals: row.inherits } }
      const { count } = await model.updateMany({
        data: { inherits: stripped.inherits ?? [] },
        where: { id: row.id, ...held },
      })
      if (count > 0) return
      const now: IamPrisma.IRoleRow | null = await this._findExact(model, row.id, 'skip')
      if (now !== null && isSameStoredInherits(now, row, byUpdatedAt)) {
        if (byUpdatedAt || updatedAtOf(now) === undefined) {
          const instead = byUpdatedAt
            ? ', by its inherits or its updatedAt'
            : ', and has no updatedAt to compare instead'
          throw unfinishedRewrite(
            row.id,
            deletedId,
            `may still inherit it: that row does not compare equal to what was read from it${instead}. Save that ` +
              'role again, then call deleteRole again.',
            `could not be compared with what was read from it, so its inherits edge to "${deletedId}" was not taken away`,
          )
        }
        byUpdatedAt = true
      }
      row = now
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
    this._assertGrantFits(subjectId, roleId, scope, opts?.actor)
    // `relationMode = "prisma"` checks no foreign key on a create, so the role is looked up first, also before a stored
    // grant counts as done: one left by a deleted role is not a grant.
    iamAssertRoleExists('prisma', await this._roleIsStored(roleId))
    await this._refuseOtherSpellingOfSubject(subjectId)
    // Read-then-write, not `upsert`: `upsert` cannot address a composite key with a `NULL` part.
    // WARN: the read is not atomic; racing unscoped grants need the `NULLS NOT DISTINCT` index from `schema.prisma`.
    const key = { roleId, scope: scope ?? null, subjectId }
    // A grant of another spelling is not this one. Where the key folds, the create collides with it: see below.
    if (
      grantsOf(await this._prisma.accessAssignment.findMany({ where: key }), subjectId, roleId, key.scope, 'scope')
        .exact
    )
      return
    let written: unknown
    try {
      written = await this._prisma.accessAssignment.create({ data: { ...key, ...provenance(opts?.actor).create } })
    } catch (err) {
      // Unknown role: translate so the refusal reads the same on every adapter (driver error kept as `cause`).
      if (isForeignKeyViolation(err)) throw iamUnknownRoleError('prisma', err)
      if (!isUniqueConstraintViolation(err)) throw err
      // A client without `$transaction` is the `tx` of a transaction of yours. A read there cannot tell whether the
      // racing grant is this one: MySQL answers from the transaction's snapshot, which lacks it, so the call threw a
      // misleading `collides`, and Postgres refuses any statement after the failed create. Coded, so an app can tell
      // it from an outage and run the transaction again.
      if (typeof Reflect.get(this._prisma, '$transaction') !== 'function') {
        const raced = fail('IAM_ASSIGN_GRANT_RACED', { adapter: 'prisma' })
        raced.cause = err
        throw raced
      }
      // A racing writer stored the grant first. Success when it is this grant; where the key folds it can be another
      // spelling of it, which no read counts as this one, so the grant asked for would not be stored.
      const held = grantsOf(
        await this._prisma.accessAssignment.findMany({ where: key }),
        subjectId,
        roleId,
        key.scope,
        'scope',
      )
      if (!held.exact) iamRefuseOtherSpelling(held.other ?? 'subjectId')
    }
    await this._refuseGrantWrittenOtherwise(written, key)
    // SECURITY: a role deleted between the lookup and the create leaves a grant without a role where no key refuses it,
    // and the grant goes to its holder again with a role created later under that id. Read after the create, the role
    // is either still stored, so its delete takes the grant with it, or gone, so the grants of it go here.
    if (await this._roleIsStored(roleId)) return
    await this._prisma.accessAssignment.deleteMany({ where: { roleId } })
    throw iamUnknownRoleError('prisma')
  }

  /**
   * Grants every row as {@link IamPrismaAdapter.assignRole} would, and refuses the batch before its first write where a
   * row would be refused: an option other than `actor`, a role that is not stored, or a subject holding a grant or a bag
   * under another spelling. The rows are written in one `$transaction`, where the client has one.
   * SECURITY: the engine wrote a Prisma batch row by row, so a row refused for another spelling threw after the rows
   * before it had landed. Two spellings of one subject, as `alice` and `ALICE` with nothing stored for either, pass
   * every check of the stored rows: only the column can tell that it takes them for one. So each subject is read again
   * inside the transaction, after the rows before it, which a column that folds answers it with, and the refusal rolls
   * them back. A client without `$transaction`, as the `tx` of a transaction of yours, writes on it, and your rollback
   * undoes them. Where `$transaction` refuses an interactive transaction, as Neon's HTTP adapter and the old Data Proxy
   * do, the rows are written one by one on the client, and a refused row takes back the rows this call wrote before it,
   * as does a role deleted once the batch has written: so the batch is atomic only where interactive transactions run,
   * and there a batch that gives one subject more than one role is refused before any write, with
   * `IAM_ENGINE_BATCH_NOT_ATOMIC`, as the engine refuses it over an adapter with no batch form.
   * WARN: Prisma ends an interactive transaction after 5 seconds by default, so a batch that takes longer fails whole.
   * A grant another writer stores meanwhile fails it with Prisma's `P2002`, where `assignRole` takes it as success.
   * @returns Indices of the rows this call created.
   */
  async assignRoleMany(rows: readonly IamAdapter.IAssignRow<TRole, TScope>[]): Promise<readonly number[] | null> {
    for (const r of rows) {
      iamAssertAssignableScope('prisma', r.scope)
      iamAssertNoAssignOptions('prisma', r.opts)
      this._assertGrantFits(r.subjectId, r.roleId, r.scope, r.opts?.actor)
    }
    if (rows.length === 0) return []
    const roleIds = [...new Set<string>(rows.map((r) => r.roleId))]
    for (const roleId of roleIds) iamAssertRoleExists('prisma', await this._roleIsStored(roleId))
    const subjectIds = [...new Set<string>(rows.map((r) => r.subjectId))]
    for (const subjectId of subjectIds) await this._refuseOtherSpellingOfSubject(subjectId)
    const created = await this._inTransaction(
      (adapter, undo) => adapter._createGrants(rows, subjectIds.length > 1, undo),
      () => {
        // SECURITY: written one by one, a check between two rows could see a grant without the ban beside it.
        const shared = iamSubjectWithManyRoles(rows)
        if (shared !== undefined) {
          throwIamError('IAM_ENGINE_BATCH_NOT_ATOMIC', { constraint: IAM_NOT_ATOMIC_CONSTRAINT, subjectId: shared })
        }
      },
    )
    // SECURITY: as in `assignRole`, read after the writes are committed. A role deleted since its lookup leaves grants
    // without a role where no key refuses them, and they go to their holders again with a role created later. Every
    // role is read before the refusal, so the grants of each one gone are taken away, not only the first one's.
    let gone = false
    for (const roleId of roleIds) {
      if (await this._roleIsStored(roleId)) continue
      await this._prisma.accessAssignment.deleteMany({ where: { roleId } })
      gone = true
    }
    if (!gone) return created
    // SECURITY: the refusal tells the engine nothing was written, so it sends no `role.assigned`. The rows this call
    // created of the roles still stored go too, or they stayed in force with no event in the audit log.
    for (const index of created) {
      const r = rows[index]
      if (r === undefined) continue
      await this._prisma.accessAssignment.deleteMany({
        where: { roleId: r.roleId, scope: r.scope ?? null, subjectId: r.subjectId },
      })
    }
    throw iamUnknownRoleError('prisma')
  }

  /**
   * Runs `write` in one `$transaction` of this client, or on the client where it has none, as a `tx` has not.
   * Where `$transaction` refuses an interactive transaction before it runs `write`, as Neon's HTTP adapter and the old
   * Data Proxy do, nothing is written, `alone` runs, to refuse what must not be written one row at a time, and then
   * `write` runs on the client with `undo`: no rollback takes its rows away.
   */
  private async _inTransaction<T>(
    write: (adapter: IamPrismaAdapter<TAction, TResource, TRole, TScope, TPrisma>, undo: boolean) => Promise<T>,
    alone: () => void = () => undefined,
  ): Promise<T> {
    const begin: unknown = Reflect.get(this._prisma, '$transaction')
    if (typeof begin !== 'function') return write(this, false)
    let started = false
    try {
      return (await begin.call(this._prisma, (tx: unknown) => {
        started = true
        return write(this.withClient(tx), false)
      })) as T
    } catch (err) {
      if (started) throw err
    }
    alone()
    return write(this, true)
  }

  /**
   * Creates, in order, each grant of `rows` not stored yet, and returns the indices of those it created. With `recheck`,
   * each subject after the first is read again before its first row: see {@link IamPrismaAdapter.assignRoleMany}.
   */
  private async _createGrants(
    rows: readonly IamAdapter.IAssignRow<TRole, TScope>[],
    recheck: boolean,
    undo: boolean,
  ): Promise<number[]> {
    const created: number[] = []
    try {
      await this._createGrantsInto(created, rows, recheck)
    } catch (err) {
      // SECURITY: with no transaction to roll back, the rows written before a refused one stayed in force with no
      // event, so they are taken away again.
      for (const index of undo ? created : []) {
        const r = rows[index]
        if (r === undefined) continue
        await this._prisma.accessAssignment.deleteMany({
          where: { roleId: r.roleId, scope: r.scope ?? null, subjectId: r.subjectId },
        })
      }
      throw err
    }
    return created
  }

  /** The loop of {@link IamPrismaAdapter._createGrants}, pushing to `created` the index of each row it creates. */
  private async _createGrantsInto(
    created: number[],
    rows: readonly IamAdapter.IAssignRow<TRole, TScope>[],
    recheck: boolean,
  ): Promise<void> {
    const seen = new Set<string>()
    for (const [index, r] of rows.entries()) {
      if (recheck && index > 0 && !seen.has(r.subjectId)) await this._refuseOtherSpellingOfSubject(r.subjectId)
      seen.add(r.subjectId)
      const key = { roleId: r.roleId, scope: r.scope ?? null, subjectId: r.subjectId }
      const stored = await this._prisma.accessAssignment.findMany({ where: key })
      const held = grantsOf(stored, r.subjectId, r.roleId, key.scope, 'scope')
      if (held.exact) continue
      let written: unknown
      try {
        written = await this._prisma.accessAssignment.create({ data: { ...key, ...provenance(r.opts?.actor).create } })
      } catch (err) {
        if (isForeignKeyViolation(err)) throw iamUnknownRoleError('prisma', err)
        // A grant of another spelling holds the key, as an earlier row's can: refused, and the transaction rolls back.
        // NOTE: the read before the create says which, since Postgres reads nothing more in a transaction after this.
        if (isUniqueConstraintViolation(err) && held.other !== undefined) iamRefuseOtherSpelling(held.other)
        throw err
      }
      await this._refuseGrantWrittenOtherwise(written, key)
      created.push(index)
    }
  }

  /**
   * Refuses a grant to `subjectId` while a grant or a bag is stored under another spelling of it, as `ERIN` for `erin`.
   * SECURITY: a column that folds, as on the MySQL tables Prisma makes or a `citext` one, keeps the grant under the
   * spelling asked, and every read compares the subject exactly, so a check of the stored spelling never read it. A ban
   * so granted did nothing, and the call reported success. See {@link IamPrismaAdapter._findExact}.
   */
  private async _refuseOtherSpellingOfSubject(subjectId: string): Promise<void> {
    const rows = await this._prisma.accessAssignment.findMany({ where: { subjectId } })
    if (rows.some((row) => !iamIsExactId(row.subjectId, subjectId))) iamRefuseOtherSpelling('subjectId')
    // Throws for a bag of another spelling.
    await this._readStoredAttributes(subjectId)
  }

  /**
   * Refuses, and deletes, a grant `create` stored under another spelling than `key`.
   * SECURITY: a Postgres `uuid` column stores a capitalised id in lower case, and a `citext` one keeps the spelling
   * asked yet compares without case, so the row a check reads is not the one asked for: every read compares the subject
   * and the scope exactly. A ban given to `0190E4F2-...` was stored, reported done, and never read.
   */
  private async _refuseGrantWrittenOtherwise(
    written: unknown,
    key: { readonly roleId: string; readonly scope: string | null; readonly subjectId: string },
  ): Promise<void> {
    if (typeof written !== 'object' || written === null) return
    const row = written as Partial<IamPrisma.IAssignmentRow> & { readonly id?: unknown }
    const otherwise =
      typeof row.subjectId === 'string' && !iamIsExactId(row.subjectId, key.subjectId)
        ? 'subjectId'
        : typeof row.roleId === 'string' && !iamIsExactId(row.roleId, key.roleId)
          ? 'roleId'
          : row.scope !== undefined &&
              row.scope !== key.scope &&
              !(typeof row.scope === 'string' && typeof key.scope === 'string' && iamIsExactId(row.scope, key.scope))
            ? 'scope'
            : undefined
    if (otherwise === undefined) return
    await this._prisma.accessAssignment.deleteMany({
      where:
        typeof row.id === 'string'
          ? { id: row.id }
          : { roleId: row.roleId ?? key.roleId, scope: row.scope ?? null, subjectId: row.subjectId ?? key.subjectId },
    })
    iamRefuseOtherSpelling(otherwise)
  }

  /** Whether a role is stored under exactly `id`. */
  private async _roleIsStored(id: string): Promise<boolean> {
    return (await this._findExact(this._prisma.accessRole, id, 'skip')) !== null
  }

  /**
   * Removes the subject's assignment of `roleId`; with no `scope`, removes it in every scope. A revoke that removed
   * nothing while the subject holds the grant under another spelling of the role or the scope throws
   * `IAM_ENGINE_PARAM_INVALID` (`reason: 'collides'`): see {@link iamRefuseRevokeOfOtherSpelling}. A column that takes
   * the two spellings for one, as MySQL's default collation does, removes the grant instead.
   */
  async revokeRole(subjectId: string, roleId: TRole, scope?: TScope): Promise<void> {
    iamAssertAssignableScope('prisma', scope, 'lookup')
    const removed = await this._prisma.accessAssignment.deleteMany({
      where: { subjectId, roleId, ...(scope !== undefined ? { scope } : {}) },
    })
    if (removed?.count !== 0) return
    // One more read, only for a revoke that removed nothing.
    const rows = await this._prisma.accessAssignment.findMany({ where: { subjectId } })
    const held = rows
      .filter((r) => iamIsExactId(r.subjectId, subjectId))
      .map((r) => ({ role: String(r.roleId), scope: r.scope == null ? null : String(r.scope) }))
    iamRefuseRevokeOfOtherSpelling(subjectId, held, roleId, scope)
  }

  /**
   * Moves an assignment to another scope in place, keeping its row (`id`, `createdAt`).
   * SECURITY: only a grant of exactly this subject, role and scope moves. A grant of another spelling of any of them at
   * either scope is refused, since the delete and the update below would reach it. See
   * {@link IamPrismaAdapter._findExact}.
   * SECURITY: onto a scope that already holds the grant, the source row is deleted and the target kept, as a Prisma
   * grant holds no terms but its key. The move deleted the target and then updated the source, so a crash or a check
   * between the two found the grant at neither scope, and a revoke of the source between them took the subject's last
   * grant with the answer `false`.
   * @returns `false` when no row of exactly `(subjectId, roleId, fromScope)` exists, or none was left to move or delete.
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
    if (toScope !== undefined) this._assertFits('scope', toScope, true)
    if (actor !== undefined) this._assertFits('actor', actor, false)
    // The moved grant is a new key in the grant's unique index: see `_assertGrantFits`.
    if (this._keepsPgKeys()) iamAssertPgGrantKeyFits(subjectId, roleId, toScope)
    const from = fromScope ?? null
    const to = toScope ?? null
    // Confirm the source row exists first, or a stale `fromScope` would delete the grant being moved onto.
    // SECURITY: the `deleteMany` and `updateMany` below reach the rows the store keeps for the ids asked, so a grant kept
    // at `org\uFFFD` is the one a move from `org\uD800` names, a grant 6.0.0 wrote so, not another spelling.
    const sourceRows = await this._prisma.accessAssignment.findMany({ where: { subjectId, roleId, scope: from } })
    const sources = grantsOf(sourceRows, subjectId, roleId, from, 'fromScope', 'as-kept')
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
      'as-kept',
    )
    if (targets.other !== undefined) iamRefuseOtherSpelling(targets.other)
    if (targets.exact && !targetRows.some(isSource)) {
      const dropped = await this._prisma.accessAssignment.deleteMany({ where: { subjectId, roleId, scope: from } })
      return dropped.count > 0
    }
    // A grant stored at the target since its read fails this update on the unique key, and nothing moves.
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
    | { readonly ok: true; readonly attrs: IamPrimitives.Attributes }
    | { readonly ok: false; readonly got: string; readonly stored: unknown }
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
      return { ok: false, got: data === null ? 'null' : Array.isArray(data) ? 'array' : typeof data, stored: data }
    }
    return { ok: true, attrs }
  }

  /**
   * Shallow-merges `attrs` into the subject's stored bag (upsert).
   * SECURITY: a stored bag the read refuses as corrupt is warned, and the write refused with `IAM_ATTRIBUTES_CORRUPT`,
   * unless `attrs` names every key the read refuses: merged onto `{}`, a write of any key dropped what the bag held, a
   * `suspended` among it. Such a write keeps every key that reads. A bag that is no object is repaired by hand.
   * WARN: the read, merge and upsert are three steps, so two writes at once can each drop the other's keys, a
   * subject's first bag included. Run them in a Serializable transaction and retry, as the docs show.
   */
  async setSubjectAttributes(
    subjectId: string,
    attrs: IamPrimitives.Attributes,
    opts?: IamAdapter.IActorOptions,
  ): Promise<void> {
    // Refuse a non-object `attrs`, which would spread into per-character keys.
    iamAssertAttributesParam('prisma', subjectId, attrs)
    iamAssertAttributeNumbersKept('prisma', subjectId, attrs)
    this._assertFits('subjectId', subjectId, true)
    if (opts?.actor !== undefined) this._assertFits('actor', opts.actor, false)
    // A failed read propagates instead of replacing the bag.
    const stored = await this._readStoredAttributes(subjectId)
    let existing: IamPrimitives.Attributes
    if (stored.ok) existing = stored.attrs
    else {
      const kept = iamRepairableAttributes(stored.stored, attrs)
      console.warn(
        `[@gentleduck/iam:prisma] existing attributes for "${subjectId}" are corrupt ` +
          `(expected a JSON object of scalar values, got ${stored.got}); ` +
          (kept === null
            ? 'the write is refused, so repair the row'
            : 'the write names every key the read refuses, so the rest are kept'),
      )
      if (kept === null) {
        throwIamError('IAM_ATTRIBUTES_CORRUPT', { adapter: 'prisma', subjectId, reason: 'not-object' })
      }
      existing = kept
    }
    const merged = { ...existing, ...attrs }
    // A stored number is written again here, and the query engine can keep it as another, so the merge is checked too.
    iamAssertAttributeNumbersKept('prisma', subjectId, merged)
    const who = provenance(opts?.actor)
    const written: unknown = await this._prisma.accessSubjectAttr.upsert({
      where: { subjectId },
      create: { subjectId, data: merged, ...who.create },
      update: { data: merged, ...who.update },
    })
    // SECURITY: a bag a `uuid` column stored in lower case is no bag of this subject: see `_refuseGrantWrittenOtherwise`.
    // The read above found none, so the upsert created this row, and it goes.
    const keptAs: unknown =
      typeof written === 'object' && written !== null ? Reflect.get(written, 'subjectId') : undefined
    if (typeof keptAs === 'string' && !iamIsExactId(keptAs, subjectId)) {
      const deleteMany: unknown = Reflect.get(this._prisma.accessSubjectAttr, 'deleteMany')
      if (typeof deleteMany === 'function') {
        await Reflect.apply(deleteMany, this._prisma.accessSubjectAttr, [{ where: { subjectId: keptAs } }])
      }
      iamRefuseOtherSpelling('subjectId')
    }
  }
}

/** The characters of `value`, as MySQL counts them: each surrogate pair once. */
function characterCount(value: string): number {
  let count = value.length
  for (let i = 0; i < value.length - 1; i++) {
    const unit = value.charCodeAt(i)
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(i + 1)
      if (next >= 0xdc00 && next <= 0xdfff) {
        count--
        i++
      }
    }
  }
  return count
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
