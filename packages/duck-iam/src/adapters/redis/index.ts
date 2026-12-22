import { hasIamErrorCode, throwIamError, throwIamValidationFailed } from '../../core/errors'
import { toError, toErrorMessage } from '../../core/errors/normalize'
import type { AccessControl, IamAdapter, IamPrimitives, IamRequest } from '../../core/types'
import { parsePolicyRow, parseRoleRow, validatePolicy, validateRole } from '../../core/validate'
import { iamAssertNoAssignOptions } from '../../shared/assign-options'
import { iamAssertRoleExists } from '../../shared/assignment-target'
import { iamAssertAttributesParam, iamNarrowAttributes } from '../../shared/attributes'
import { iamRowErrorReporter } from '../../shared/row-error-reporter'
import {
  iamAssertSavablePolicy,
  iamAssertSavableRole,
  iamNormalizePolicy,
  iamRoleWithoutInherit,
  iamUnreadablePolicy,
  iamUnreadableRole,
} from '../../shared/rows'
import { iamAssertAssignableScope } from '../../shared/scope'
import { iamAsRoleLiteral, iamAsScopeLiteral } from '../../shared/tenant-literals'
import { illFormedComparedTextIn, LONE_SURROGATE } from '../../shared/well-formed'

/** Redis adapter integration types. Type-only namespace - zero bundle cost. */
export namespace IamRedis {
  /**
   * Minimal Redis client surface {@link IamRedisAdapter} needs. ioredis satisfies it; node-redis v4+ needs a small
   * wrapper, because it spells the commands `hSet`, `hGetAll`, `sAdd`.
   */
  export interface ILike {
    get(key: string): Promise<string | null>
    set(key: string, value: string): Promise<unknown>
    del(...keys: string[]): Promise<number>
    hset(key: string, field: string, value: string): Promise<number>
    hget(key: string, field: string): Promise<string | null>
    hdel(key: string, ...fields: string[]): Promise<number>
    hkeys(key: string): Promise<string[]>
    hvals(key: string): Promise<string[]>
    hgetall(key: string): Promise<Record<string, string>>
    sadd(key: string, ...members: string[]): Promise<number>
    srem(key: string, ...members: string[]): Promise<number>
    smembers(key: string): Promise<string[]>
    /** Optional Lua EVAL (ioredis positional shape), used to migrate legacy assignments atomically across processes. */
    eval?(script: string, numkeys: number, ...keysAndArgs: string[]): Promise<unknown>
    /**
     * Optional `KEYS`, used only by `deleteRole`; without it the role's grants stay and `onPolicyError` says so.
     * NOTE: `KEYS`, not `SCAN`, because ioredis and node-redis share its signature but not `SCAN`'s.
     */
    keys?(pattern: string): Promise<string[]>
  }

  /** Describes the configuration required to construct a {@link IamRedisAdapter}. */
  export interface IConfig<TClient extends ILike = ILike> {
    /** Provides the Redis client instance: ioredis, or a wrapper with the same commands. */
    client: TClient
    /** Optional key prefix that namespaces every duck-iam key. */
    keyPrefix?: string
    /**
     * Called when a stored row fails JSON parse or shape validation, or a migration or cascade cannot complete.
     * SECURITY: a bad policy, role or attribute blob is reported and then throws, never skipped.
     */
    onPolicyError?: IamAdapter.RowErrorHandler<'redis'>
    /**
     * Rewrite legacy space-separated assignment members to the NUL-separated form on read. Off by default.
     * WARN: a spaced role id reads as role + scope; enable only if every member was written by the old encoder.
     */
    migrateLegacyAssignments?: boolean
  }
}

/** The issue of a valid policy or role row kept under a hash field that is not its id. */
function idIsNotField(id: string): string {
  return `its id ${JSON.stringify(id)} is not the field it is stored under`
}

/** Every half of a surrogate pair without the other half, as {@link LONE_SURROGATE} finds one. */
const LONE_SURROGATES = new RegExp(LONE_SURROGATE.source, 'gu')
/** Where JSON text may hold a lone surrogate: one itself, or the `\u` escape of half a pair. */
const MAY_HOLD_LONE_SURROGATE = /[\uD800-\uDFFF]|\\u[dD][89a-fA-F]/u

/**
 * `text` as Redis gives it back. Redis keeps a key, a hash field and a set member as UTF-8, where a lone surrogate
 * becomes U+FFFD, as `Buffer.from(text, 'utf8').toString('utf8')` does. A JSON value keeps it, as a `\u` escape.
 */
function asRedisKeepsIt(text: string): string {
  return text.replace(LONE_SURROGATES, '\uFFFD')
}

/**
 * Why a valid row read from the hash field `field` cannot be used, or `undefined` when it can.
 * SECURITY: Redis keeps a field and a grant as UTF-8, with U+FFFD for each lone surrogate, while the row keeps the
 * surrogate. A role saved that way is held by nobody, and a deny that names it, in its targets or a condition, reaches
 * none of its holders while their other roles still allow. So such a row is refused, as a copy under another field is.
 * Only text compared with a field, a key or a member is checked ({@link illFormedComparedTextIn}): a name, a
 * description or metadata that 6.0.0 saved with such text stays readable.
 */
function storedRowProblem(
  kind: 'policy' | 'role',
  row: object,
  id: string,
  field: string,
  raw: string,
): string | undefined {
  if (LONE_SURROGATE.test(id)) {
    return (
      `its id ${JSON.stringify(id)} is not well-formed text, which Redis cannot keep in its field or its grants: ` +
      'save the row again under a well-formed id, and delete this one'
    )
  }
  if (id !== field) return idIsNotField(id)
  // PERF: the walk runs only for a row whose JSON may hold a lone surrogate, and once per load, not per check.
  const found = MAY_HOLD_LONE_SURROGATE.test(raw) ? illFormedComparedTextIn(kind, row) : undefined
  if (found === undefined) return undefined
  const where = found.key ? `a key of ${found.path || 'the row'}` : found.path
  return (
    `${where} is ${JSON.stringify(found.text)}, which is not well-formed text: Redis keeps an id, a scope or a grant ` +
    'as UTF-8, where half of a surrogate pair becomes U+FFFD, so it may not match what it names. Save the row again ' +
    'with well-formed text'
  )
}

/**
 * Refuses a subject id Redis cannot keep apart from others. It is part of the keys of the subject's grants and
 * attributes, which Redis keeps as UTF-8, so `x\uD800`, `x\uDBFF` and `x\uFFFD` would be one subject.
 * SECURITY: each of them read the roles and attributes of the others, a wrong allow. A check for such an id denies.
 */
function assertKeepableSubjectId(subjectId: string): void {
  if (!LONE_SURROGATE.test(subjectId)) return
  throwIamValidationFailed('request', [
    {
      code: 'INVALID_TYPE',
      message:
        '"subjectId" must be well-formed text: Redis keeps it in a key as UTF-8, where a lone surrogate becomes ' +
        'U+FFFD, so it would share the grants and attributes of another subject',
      path: 'subjectId',
      type: 'error',
    },
  ])
}

/**
 * Refuses a row whose `json` holds text that is not well-formed where the read path would refuse it, the set the
 * engine's own save and import check ({@link illFormedComparedTextIn}).
 * NOTE: `JSON.stringify` writes a lone surrogate as an escape, so a row without one is passed by one regex test.
 */
function assertKeepableRow(kind: 'policy' | 'role', json: string): void {
  if (!MAY_HOLD_LONE_SURROGATE.test(json)) return
  const found = illFormedComparedTextIn(kind, JSON.parse(json))
  if (found === undefined) return
  // The path never quotes a key, since the message goes back to whoever sent the row.
  const where = found.path === '' ? 'the row' : `"${found.path}"`
  throwIamValidationFailed(kind, [
    {
      code: 'INVALID_TYPE',
      message:
        `${found.key ? `a key of ${where}` : where} must be well-formed text: Redis keeps an id in a field or a grant as UTF-8, ` +
        'where a lone surrogate becomes U+FFFD',
      path: found.path,
      type: 'error',
    },
  ])
}

/**
 * Redis-backed adapter using hashes and sets.
 * INFO: keys are `${p}policies` (hash), `${p}roles` (hash), `${p}assignments:${id}` (set of `roleId\x00scope`)
 * and `${p}attrs:${id}` (JSON string), where `p` is `keyPrefix`.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @template TClient - The Redis client surface required; see {@link IamRedis.ILike}.
 */
export class IamRedisAdapter<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TClient extends IamRedis.ILike = IamRedis.ILike,
> implements IamAdapter.IAdapter<TAction, TResource, TRole, TScope>
{
  private _client: TClient
  private _prefix: string
  private _reportPolicyError: (err: Error, rowId: string) => void
  /**
   * Per-assignments-key promise chain, so a migration cannot re-add a member a concurrent revoke just removed.
   * NOTE: in-process only; across processes only the Lua `eval` migration is atomic.
   */
  private _assignmentWriteLocks = new Map<string, Promise<unknown>>()
  private _migrateLegacyAssignments: boolean

  constructor(config: IamRedis.IConfig<TClient>) {
    this._client = config.client
    this._prefix = config.keyPrefix ?? ''
    this._reportPolicyError = iamRowErrorReporter('redis', config.onPolicyError)
    this._migrateLegacyAssignments = config.migrateLegacyAssignments ?? false
  }

  /**
   * Parses and validates a stored policy; on failure it reports, then throws, as `_safeParseRole` does.
   * SECURITY: an unreadable policy is refused, not skipped, because it may be the one that denies.
   */
  private _safeParsePolicy(raw: string, rowId: string): AccessControl.IPolicy<TAction, TResource, TRole> {
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch (err) {
      const detail = toError(err)
      this._reportPolicyError(detail, rowId)
      throw iamUnreadablePolicy('redis', rowId, detail.message)
    }
    const policy = parsePolicyRow<TAction, TResource, TRole>(parsed)
    if (policy === null) {
      const issues = validatePolicy(parsed)
        .issues.map((i) => i.message)
        .join('; ')
      this._reportPolicyError(new Error(`Invalid policy "${rowId}": ${issues}`), rowId)
      throw iamUnreadablePolicy('redis', rowId, issues)
    }
    return policy
  }

  private _safeParseRole(raw: string, rowId: string): AccessControl.IRole<TAction, TResource, TRole, TScope> {
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch (err) {
      this._reportPolicyError(toError(err), rowId)
      throw iamUnreadableRole('redis', rowId, toErrorMessage(err))
    }
    const role = parseRoleRow<TAction, TResource, TRole, TScope>(parsed)
    if (role === null) {
      const issues = validateRole(parsed)
        .issues.map((i) => i.message)
        .join('; ')
      this._reportPolicyError(new Error(`Invalid role "${rowId}": ${issues}`), rowId)
      throw iamUnreadableRole('redis', rowId, issues)
    }
    return role
  }

  /**
   * {@link _safeParsePolicy} for a row read by its hash field, which must be the policy's id, with no text in it
   * that is not well-formed ({@link storedRowProblem}).
   * SECURITY: `deletePolicy` removes the field and the engine goes by id, so a copy kept under another field with the
   * id it was copied with went on deciding after that policy was deleted.
   */
  private _policyAt(field: string, raw: string): AccessControl.IPolicy<TAction, TResource, TRole> {
    const policy = this._safeParsePolicy(raw, field)
    const detail = storedRowProblem('policy', policy, policy.id, field, raw)
    if (detail === undefined) return policy
    this._reportPolicyError(new Error(`Invalid policy "${field}": ${detail}`), field)
    throw iamUnreadablePolicy('redis', field, detail)
  }

  /**
   * {@link _safeParseRole} for a row read by its hash field, which must be the role's id, with no text in it that
   * is not well-formed ({@link storedRowProblem}).
   * SECURITY: the engine holds one role per id, so a role block copied under a new field that kept the id it was copied
   * with stood in for that role, and its holders got the copy's permissions.
   * NOTE: `deleteRole`'s sweep reads with `_safeParseRole`, so it still strips an edge from such a row.
   */
  private _roleAt(field: string, raw: string): AccessControl.IRole<TAction, TResource, TRole, TScope> {
    const role = this._safeParseRole(raw, field)
    const detail = storedRowProblem('role', role, role.id, field, raw)
    if (detail === undefined) return role
    this._reportPolicyError(new Error(`Invalid role "${field}": ${detail}`), field)
    throw iamUnreadableRole('redis', field, detail)
  }

  private _policiesKey(): string {
    return `${this._prefix}policies`
  }
  private _rolesKey(): string {
    return `${this._prefix}roles`
  }
  /** The key of the subject's grants; refuses an id that is not well-formed ({@link assertKeepableSubjectId}). */
  private _assignmentsKey(subjectId: string): string {
    assertKeepableSubjectId(subjectId)
    return `${this._prefix}assignments:${subjectId}`
  }
  /** The key of the subject's attributes. Refuses a subject id that is not well-formed. */
  private _attrsKey(subjectId: string): string {
    assertKeepableSubjectId(subjectId)
    return `${this._prefix}attrs:${subjectId}`
  }
  /**
   * {@link _assignmentsKey} for a removal, which takes a subject id that is not well-formed too, in the form Redis
   * keeps it, so a grant 6.0.0 made under such an id can always be taken away.
   * WARN: that key is shared by every id Redis keeps the same way, so the grant goes for each of them.
   */
  private _assignmentsKeyToRemoveFrom(subjectId: string): string {
    return `${this._prefix}assignments:${asRedisKeepsIt(subjectId)}`
  }

  /**
   * Role/scope separator in an assignment member.
   * SECURITY: NUL is refused in role and scope at encode time, so a decode can never split in the wrong place.
   */
  private static readonly _SEP = '\0'

  /**
   * A member in the old space-separated form: exactly one space, no NUL. Always `false` unless opted in.
   * WARN: a global grant of a spaced role id looks identical; misreading it grants the prefix and deletes the original.
   */
  private _isLegacyEncoded(member: string): boolean {
    if (!this._migrateLegacyAssignments) return false
    if (member.includes(IamRedisAdapter._SEP)) return false
    const first = member.indexOf(' ')
    if (first === -1) return false
    return member.indexOf(' ', first + 1) === -1
  }

  private _encodeAssignment(roleId: TRole, scope?: TScope | null): string {
    const r: string = roleId
    // SECURITY: "" spells "no scope" in this encoding, so an empty scope would decode as a global grant.
    // Guarded here as well as in `assignRole`/`revokeRole`, so no internal caller has to remember.
    iamAssertAssignableScope('redis', scope, 'lookup')
    const s: string = scope ?? ''
    if (r.includes(IamRedisAdapter._SEP)) {
      throwIamError('IAM_REDIS_ASSIGNMENT_ENCODING_INVALID', { field: 'role' })
    }
    if (s.includes(IamRedisAdapter._SEP)) {
      throwIamError('IAM_REDIS_ASSIGNMENT_ENCODING_INVALID', { field: 'scope' })
    }
    return `${r}${IamRedisAdapter._SEP}${s}`
  }
  private _decodeAssignment(member: string): { role: TRole; scope?: TScope } {
    const sep = member.indexOf(IamRedisAdapter._SEP)
    if (sep === -1) {
      // Space-separated legacy member, decoded only under `migrateLegacyAssignments`; the read path re-encodes it.
      if (this._isLegacyEncoded(member)) {
        const legacySep = member.indexOf(' ')
        const role = iamAsRoleLiteral<TRole>(member.slice(0, legacySep))
        const scope = member.slice(legacySep + 1)
        return scope === '' ? { role } : { role, scope: iamAsScopeLiteral<TScope>(scope) }
      }
      return { role: iamAsRoleLiteral<TRole>(member) }
    }
    const role = iamAsRoleLiteral<TRole>(member.slice(0, sep))
    const scope = member.slice(sep + 1)
    return scope === '' ? { role } : { role, scope: iamAsScopeLiteral<TScope>(scope) }
  }

  /** Runs `task` after any in-flight task on `key`, ordering writes to one assignments key within this process. */
  private _runSerialised<T>(key: string, task: () => Promise<T>): Promise<T> {
    const prev = this._assignmentWriteLocks.get(key) ?? Promise.resolve()
    const next = prev.then(task, task)
    // Tail swallows the rejection only on the chain copy; caller owns `next`'s.
    const tail = next.then(
      () => undefined,
      () => undefined,
    )
    const settled = tail.finally(() => {
      if (this._assignmentWriteLocks.get(key) === settled) this._assignmentWriteLocks.delete(key)
    })
    this._assignmentWriteLocks.set(key, settled)
    return next
  }

  /**
   * Re-encodes the subject's legacy members in the NUL form. Idempotent and best-effort.
   * NOTE: failures are reported, not thrown, so a migration never blocks authorization; the next read retries.
   */
  private async _migrateLegacyAssignment(subjectId: string, members: string[]): Promise<void> {
    const legacy = members.filter((m) => this._isLegacyEncoded(m))
    if (legacy.length === 0) return
    const key = this._assignmentsKey(subjectId)
    // INFO: a Lua script runs atomically in Redis, so it is safe across processes; without `eval`, serialise locally.
    if (typeof this._client.eval === 'function') {
      await this._migrateLegacyAssignmentLua(key, subjectId, legacy)
      return
    }
    await this._runSerialised(key, async () => {
      try {
        const current = await this._client.smembers(key)
        const stillLegacy = current.filter((m) => this._isLegacyEncoded(m))
        if (stillLegacy.length === 0) return
        const reEncoded: string[] = []
        for (const m of stillLegacy) {
          const decoded = this._decodeAssignment(m)
          reEncoded.push(this._encodeAssignment(decoded.role, decoded.scope))
        }
        await this._client.sadd(key, ...reEncoded)
        await this._client.srem(key, ...stillLegacy)
      } catch (err) {
        this._reportPolicyError(toError(err), `assignments:${subjectId}`)
      }
    })
  }

  /**
   * Cross-process atomic legacy-assignment migration via Redis EVAL; ARGV pairs `[migrated, legacy]`.
   * SECURITY: only a member that is still there is rewritten. The pairs come from an earlier read, and a grant
   * revoked since then must stay revoked.
   */
  private static readonly _MIGRATE_LUA = `
    local key = KEYS[1]
    for i = 1, #ARGV, 2 do
      local migrated = ARGV[i]
      local legacy = ARGV[i + 1]
      if redis.call('SREM', key, legacy) == 1 then
        redis.call('SADD', key, migrated)
      end
    end
    return 'OK'
  `

  private async _migrateLegacyAssignmentLua(key: string, subjectId: string, legacy: string[]): Promise<void> {
    try {
      const args: string[] = []
      for (const m of legacy) {
        const decoded = this._decodeAssignment(m)
        args.push(this._encodeAssignment(decoded.role, decoded.scope))
        args.push(m)
      }
      const evalFn = this._client.eval
      if (!evalFn) return
      await evalFn.call(this._client, IamRedisAdapter._MIGRATE_LUA, 1, key, ...args)
    } catch (err) {
      this._reportPolicyError(toError(err), `assignments:${subjectId}`)
    }
  }

  /** Lists every stored policy; throws if any row is unreadable. */
  async listPolicies(_opts?: IamAdapter.IReadOptions): Promise<AccessControl.IPolicy<TAction, TResource, TRole>[]> {
    const entries = await this._client.hgetall(this._policiesKey())
    const out: AccessControl.IPolicy<TAction, TResource, TRole>[] = []
    for (const [rowId, raw] of Object.entries(entries)) out.push(this._policyAt(rowId, raw))
    return out
  }

  /** Fetches a policy by id, or `null` when absent; throws if the row is unreadable. */
  async getPolicy(
    id: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<AccessControl.IPolicy<TAction, TResource, TRole> | null> {
    const value = await this._client.hget(this._policiesKey(), id)
    if (value === null) return null
    // A field is kept as UTF-8, so such an id reaches the row of its U+FFFD form, which it does not name.
    if (LONE_SURROGATE.test(id) && this._safeParsePolicy(value, id).id === asRedisKeepsIt(id)) return null
    return this._policyAt(id, value)
  }

  /** Stores or overwrites a policy under its id. Refuses text that is not well-formed, which Redis cannot keep. */
  async savePolicy(p: AccessControl.IPolicy<TAction, TResource, TRole>): Promise<void> {
    iamAssertSavablePolicy('redis', p)
    const json = JSON.stringify(iamNormalizePolicy(p))
    assertKeepableRow('policy', json)
    await this._client.hset(this._policiesKey(), p.id, json)
  }

  /** Removes a policy by id. */
  async deletePolicy(id: string): Promise<void> {
    await this._client.hdel(this._policiesKey(), id)
  }

  /** Lists every stored role; throws if any row is unreadable. */
  async listRoles(_opts?: IamAdapter.IReadOptions): Promise<AccessControl.IRole<TAction, TResource, TRole, TScope>[]> {
    const entries = await this._client.hgetall(this._rolesKey())
    const out: AccessControl.IRole<TAction, TResource, TRole, TScope>[] = []
    for (const [rowId, raw] of Object.entries(entries)) out.push(this._roleAt(rowId, raw))
    return out
  }

  /** Fetches a role by id, or `null` when absent. Throws (via {@link iamUnreadableRole}) when the row is unreadable. */
  async getRole(
    id: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<AccessControl.IRole<TAction, TResource, TRole, TScope> | null> {
    const value = await this._client.hget(this._rolesKey(), id)
    if (value === null) return null
    // A field is kept as UTF-8, so such an id reaches the row of its U+FFFD form, which it does not name.
    if (LONE_SURROGATE.test(id) && this._safeParseRole(value, id).id === asRedisKeepsIt(id)) return null
    return this._roleAt(id, value)
  }

  /** Stores or overwrites a role under its id. Refuses text that is not well-formed, which Redis cannot keep. */
  async saveRole(r: AccessControl.IRole<TAction, TResource, TRole, TScope>): Promise<void> {
    iamAssertSavableRole('redis', r)
    const json = JSON.stringify(r)
    assertKeepableRow('role', json)
    await this._client.hset(this._rolesKey(), r.id, json)
  }

  /**
   * Removes a role, every grant naming it (a `KEYS` sweep) and every `inherits` edge pointing at it.
   * SECURITY: a kept orphan grant or edge would be held again by its old subjects if the id is recreated.
   */
  async deleteRole(id: string): Promise<void> {
    await this._client.hdel(this._rolesKey(), id)
    await this._disinheritEverywhere(id)
    // A grant reads back as Redis keeps it, with U+FFFD for each lone surrogate, so it is looked for in that form.
    await this._revokeEverywhere(asRedisKeepsIt(id))
  }

  /**
   * Rewrites every readable role that inherits `deletedId` without that edge.
   * NOTE: an edge names a role as its JSON keeps it and the field as Redis keeps it, so `r\uD800` in `inherits` is
   * the role `r\uFFFD` a UI shows. Both are compared as Redis keeps them, so a delete by either form takes the edge.
   */
  private async _disinheritEverywhere(deletedId: string): Promise<void> {
    const entries = await this._client.hgetall(this._rolesKey())
    for (const [rowId, raw] of Object.entries(entries)) {
      const role = this._safeParseRole(raw, rowId)
      const stripped = iamRoleWithoutInherit(role, deletedId, asRedisKeepsIt)
      if (stripped !== null) await this._client.hset(this._rolesKey(), rowId, JSON.stringify(stripped))
    }
  }

  /**
   * Drops every assignment naming `roleId`, scoped and global, for every subject.
   * NOTE: each key is serialised because the read, filter and `SREM` are separate commands.
   */
  private async _revokeEverywhere(roleId: string): Promise<void> {
    const list = this._client.keys
    if (list === undefined) {
      this._reportPolicyError(
        new Error(
          'the role was deleted but its grants were not: this client exposes no `keys`, ' +
            'so the assignment sets cannot be enumerated. Revoke them explicitly, or pass a ' +
            'client (ioredis, node-redis v4+) that implements it.',
        ),
        `roles:${roleId}`,
      )
      return
    }
    const keys = await list.call(this._client, `${globLiteral(this._prefix)}assignments:*`)
    for (const key of keys) {
      await this._runSerialised(key, async () => {
        const stale = (await this._client.smembers(key)).filter((m) => this._decodeAssignment(m).role === roleId)
        if (stale.length === 0) return
        await this._client.srem(key, ...stale)
      })
    }
  }

  /** Raw assignment members for a subject, migrating any legacy-encoded ones first. */
  private async _readAssignmentMembers(subjectId: string): Promise<string[]> {
    const members = await this._client.smembers(this._assignmentsKey(subjectId))
    await this._migrateLegacyAssignment(subjectId, members)
    return members
  }

  /** Lists the subject's global role ids, deduplicated; scoped grants come from `getSubjectScopedRoles`. */
  async getSubjectRoles(subjectId: string, _opts?: IamAdapter.IReadOptions): Promise<TRole[]> {
    const members = await this._readAssignmentMembers(subjectId)
    const roles = new Set<TRole>()
    for (const m of members) {
      const decoded = this._decodeAssignment(m)
      if (decoded.scope !== undefined) continue
      roles.add(decoded.role)
    }
    return Array.from(roles)
  }

  /** Lists the subject's scoped `(role, scope)` grants; global grants are excluded. */
  async getSubjectScopedRoles(
    subjectId: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<IamRequest.IScopedRole<TRole, TScope>[]> {
    const members = await this._readAssignmentMembers(subjectId)
    const out: IamRequest.IScopedRole<TRole, TScope>[] = []
    for (const m of members) {
      const decoded = this._decodeAssignment(m)
      if (decoded.scope !== undefined) out.push({ role: decoded.role, scope: decoded.scope })
    }
    return out
  }

  /**
   * Grants a role, optionally within a scope. Idempotent (set semantics).
   * Refuses a role that is not stored; see {@link iamAssertRoleExists}.
   */
  async assignRole(subjectId: string, roleId: TRole, scope?: TScope, opts?: IamAdapter.IAssignOptions): Promise<void> {
    iamAssertAssignableScope('redis', scope)
    iamAssertNoAssignOptions('redis', opts)
    // SECURITY: Redis keeps a member as UTF-8, with U+FFFD for each lone surrogate, so the grant would land on another
    // role or scope than the one named, such as a stored `r\uFFFD` for `r\uD800`. `revokeRole` still takes one away.
    if (LONE_SURROGATE.test(roleId)) throwIamError('IAM_REDIS_ASSIGNMENT_ENCODING_INVALID', { field: 'role' })
    if (scope != null && LONE_SURROGATE.test(scope)) {
      throwIamError('IAM_REDIS_ASSIGNMENT_ENCODING_INVALID', { field: 'scope' })
    }
    // Encode first, so an id this encoding cannot carry is refused for that reason, not as a missing role.
    const member = this._encodeAssignment(roleId, scope)
    iamAssertRoleExists('redis', await this._roleStored(roleId))
    const key = this._assignmentsKey(subjectId)
    // Serialise against the migration path.
    const kept = await this._runSerialised(key, async () => {
      await this._client.sadd(key, member)
      // SECURITY: `deleteRole` removes the role, then sweeps its grants. A grant added after the sweep, by a call that
      // found the role before it went, outlived it, and whoever created the id again handed it back. Such a grant is
      // added after the role went, so looking again finds it gone. Not one Lua script, which on Redis Cluster would
      // fail unless both keys share a hash slot.
      if (await this._roleStored(roleId)) return true
      await this._client.srem(key, member)
      return false
    })
    iamAssertRoleExists('redis', kept)
  }

  /** Whether a role is stored under `roleId`. `hget`, not `hexists`, so the client interface needs no other method. */
  private async _roleStored(roleId: string): Promise<boolean> {
    return (await this._client.hget(this._rolesKey(), roleId)) !== null
  }

  /** Revokes a role grant; without `scope`, removes the role in every scope and globally. */
  async revokeRole(subjectId: string, roleId: TRole, scope?: TScope): Promise<void> {
    iamAssertAssignableScope('redis', scope, 'lookup')
    // A grant of an id that is not well-formed reads back with U+FFFD in its place, so it is looked for in that form.
    // SECURITY: such a grant can always be taken away, though it can no longer be made.
    if (LONE_SURROGATE.test(roleId)) {
      return this.revokeRole(subjectId, iamAsRoleLiteral<TRole>(asRedisKeepsIt(roleId)), scope)
    }
    const key = this._assignmentsKeyToRemoveFrom(subjectId)
    // Serialised so a racing migration cannot SADD the migrated member after this SREM.
    await this._runSerialised(key, async () => {
      if (scope !== undefined) {
        // Also removes the legacy space-separated member, so a partially migrated set is cleaned in one call.
        const migrated = this._encodeAssignment(roleId, scope)
        const legacy = `${roleId} ${scope}`
        await this._client.srem(key, migrated, legacy)
        return
      }
      const members = await this._client.smembers(key)
      const targets = members.filter((m) => this._decodeAssignment(m).role === roleId)
      if (targets.length > 0) {
        await this._client.srem(key, ...targets)
      }
    })
  }

  /** Reads the subject's attributes, or `{}` when none are stored; throws on a corrupt blob. */
  async getSubjectAttributes(subjectId: string, _opts?: IamAdapter.IReadOptions): Promise<IamPrimitives.Attributes> {
    const value = await this._client.get(this._attrsKey(subjectId))
    if (value === null) return {}
    let parsed: unknown
    try {
      parsed = JSON.parse(value)
    } catch (err) {
      // SECURITY: corrupt is not empty; returning {} would strip the subject's attributes from every decision.
      this._reportPolicyError(toError(err), subjectId)
      throwIamError('IAM_ATTRIBUTES_CORRUPT', { adapter: 'redis', subjectId, reason: 'parse-failed' })
    }
    const attrs = iamNarrowAttributes(parsed)
    if (attrs === null) {
      this._reportPolicyError(
        new Error(`Attributes for "${subjectId}" must be a JSON object of scalar values`),
        subjectId,
      )
      throwIamError('IAM_ATTRIBUTES_CORRUPT', { adapter: 'redis', subjectId, reason: 'not-object' })
    }
    return attrs
  }

  /** Shallow-merges `attrs` into the subject's stored attributes. */
  async setSubjectAttributes(subjectId: string, attrs: IamPrimitives.Attributes): Promise<void> {
    iamAssertAttributesParam('redis', subjectId, attrs)
    // SECURITY: only a corrupt blob (`IAM_ATTRIBUTES_CORRUPT`) merges as `{}`, so an operator can overwrite it.
    // Any other read failure throws, since merging into a bag nobody read would replace it. Matched by code, not
    // `instanceof`, so a duplicated package copy of IamError still matches.
    let existing: IamPrimitives.Attributes
    try {
      existing = await this.getSubjectAttributes(subjectId)
    } catch (err) {
      if (!hasIamErrorCode(err, 'IAM_ATTRIBUTES_CORRUPT')) throw err
      this._reportPolicyError(err, subjectId)
      existing = {}
    }
    const merged = { ...existing, ...attrs }
    await this._client.set(this._attrsKey(subjectId), JSON.stringify(merged))
  }
}

/**
 * Escapes Redis `KEYS` glob metacharacters (`\` is the escape) so `keyPrefix` matches as literal text.
 * SECURITY: a raw `app[1]:` prefix would miss its own keys and sweep grants in the `app1:` namespace instead.
 */
function globLiteral(text: string): string {
  return text.replace(/[\\*?[\]]/g, (ch) => `\\${ch}`)
}

/** Factory around {@link IamRedisAdapter}, for callers who prefer functions to `new`. */
export function iamRedisAdapter(...args: ConstructorParameters<typeof IamRedisAdapter>): IamRedisAdapter {
  return new IamRedisAdapter(...args)
}
