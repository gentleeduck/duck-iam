import { type IamKnownOptions, type IamOptionsProblem, iamReadOptions } from '../../core/config/read-options'
import { fail, hasIamErrorCode, throwIamError, throwIamValidationFailed } from '../../core/errors'
import { toError, toErrorMessage } from '../../core/errors/normalize'
import type { AccessControl, IamAdapter, IamPrimitives, IamRequest } from '../../core/types'
import { parsePolicyRow, parseRoleRow, validatePolicy, validateRole } from '../../core/validate'
import { iamAssertNoAssignOptions } from '../../shared/assign-options'
import { iamAssertRoleExists } from '../../shared/assignment-target'
import { iamAssertAttributesParam, iamNarrowAttributes, iamRepairableAttributes } from '../../shared/attributes'
import { iamRefuseRevokeOfOtherSpelling } from '../../shared/exact-id'
import { type IamRowReportKind, iamRowErrorReporter } from '../../shared/row-error-reporter'
import {
  iamDuplicateJsonKey,
  iamDuplicateKeyReport,
  iamRoleWithoutInherit,
  iamSavablePolicyCopy,
  iamSavableRoleCopy,
  iamUnreadablePolicy,
  iamUnreadableRole,
} from '../../shared/rows'
import { iamAssertAssignableScope } from '../../shared/scope'
import { iamAsRoleLiteral, iamAsScopeLiteral } from '../../shared/tenant-literals'
import { asKeptAsUtf8, illFormedComparedTextIn, LONE_SURROGATE } from '../../shared/well-formed'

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
    /** Answers how many fields it created, 0 for an update, as Redis does: `deleteRole` without `eval` relies on it. */
    hset(key: string, field: string, value: string): Promise<number>
    hget(key: string, field: string): Promise<string | null>
    hdel(key: string, ...fields: string[]): Promise<number>
    hkeys(key: string): Promise<string[]>
    hvals(key: string): Promise<string[]>
    hgetall(key: string): Promise<Record<string, string>>
    sadd(key: string, ...members: string[]): Promise<number>
    srem(key: string, ...members: string[]): Promise<number>
    smembers(key: string): Promise<string[]>
    /**
     * Optional Lua EVAL (ioredis positional shape), used to migrate legacy assignments atomically across processes,
     * by `deleteRole` to write a role that inherits the deleted one back only while it holds what was read, and by
     * `savePolicy` and `deletePolicy` to write a policy and its place in the saved order in one step, which on a Cluster
     * takes a hash tag in `keyPrefix`; without it two processes saving at once can give two policies one place.
     * `setSubjectAttributes` writes its merge with it only over the bag it read, so a write landing between is kept;
     * without it, such a write is overwritten. On an ioredis `Cluster` whose `scaleReads` is not `'master'`, the reads a write depends on go through it too, so
     * that the master answers them and not a replica.
     */
    eval?(script: string, numkeys: number, ...keysAndArgs: string[]): Promise<unknown>
    /**
     * Optional `KEYS`, used only by `deleteRole` on a client that is not ioredis; without it the role's grants stay and
     * `onPolicyError` says so. It must answer every key the pattern matches, on every node, named as the other methods
     * take them, so a wrapper that adds a key prefix of its own adds it to the pattern and takes it off the names.
     * NOTE: an ioredis `Redis` or `Cluster` is swept with `SCAN` on each master instead. `SCAN` is not part of this
     * interface because node-redis spells it differently.
     */
    keys?(pattern: string): Promise<string[]>
  }

  /** Describes the configuration required to construct a {@link IamRedisAdapter}. */
  export interface IConfig<TClient extends ILike = ILike> {
    /** Provides the Redis client instance: ioredis, or a wrapper with the same commands. */
    client: TClient
    /**
     * Optional key prefix that namespaces every duck-iam key. A prefix with `assignments:` in it is refused
     * (`IAM_ENGINE_INVALID_CONFIG`): every key under it reads as an assignment set of the adapter whose prefix is the
     * part before, whose `deleteRole` sweeps them, so a tenant named `assignments` under `iam:` lost its bans to the
     * root's.
     */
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

/** Every option of {@link IamRedis.IConfig}, which the constructor reads by name. */
const REDIS_OPTIONS: IamKnownOptions<IamRedis.IConfig> = {
  client: true,
  keyPrefix: true,
  migrateLegacyAssignments: true,
  onPolicyError: true,
}

/** Throws for a config `iamReadOptions` refuses: no object, or an option the adapter does not know. */
function refuseRedisOptions(problem: IamOptionsProblem): never {
  if (problem.reason === 'not-an-object') {
    return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: 'an object of IamRedisAdapter options',
      field: 'config',
      got: problem.got,
    })
  }
  return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
    constraint: 'an option of IamRedisAdapter',
    field: problem.key,
    got: 'unknown option',
    ...(problem.nearest !== undefined && { nearest: problem.nearest }),
  })
}

/** The issue of a valid policy or role row kept under a hash field that is not its id. */
function idIsNotField(id: string): string {
  return `its id ${JSON.stringify(id)} is not the field it is stored under`
}

/** Every half of a surrogate pair without the other half, as {@link LONE_SURROGATE} finds one. */
/** Where JSON text may hold a lone surrogate: one itself, or the `\u` escape of half a pair. */
const MAY_HOLD_LONE_SURROGATE = /[\uD800-\uDFFF]|\\u[dD][89a-fA-F]/u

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
    // SECURITY: deleting a role takes its grants. Saved under a new id and deleted before its holders had the new one,
    // a ban role was lifted for good, and nothing recorded who held it, so the order is part of the fix, as
    // `illFormedComparedTextProblem` gives it. A policy holds no grants.
    const fix =
      kind === 'role'
        ? 'save the role again under a well-formed id, grant that id to every holder of this one and point the ' +
          'policies at it, and only then delete this one, since deleting it takes its grants'
        : 'save the row again under a well-formed id, and delete this one'
    return `its id ${JSON.stringify(id)} is not well-formed text, which Redis cannot keep in its field or its grants: ${fix}`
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
 * Redis-backed adapter using hashes and sets.
 * INFO: keys are `${p}policies` (hash), `${p}policy-order` (hash of each policy's place in the order saved, since
 * 6.1.0), `${p}roles` (hash), `${p}assignments:${id}` (set of `roleId\x00scope`) and `${p}attrs:${id}` (JSON string),
 * where `p` is `keyPrefix`.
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
  private _reportPolicyError: (err: Error, rowId: string, kind?: IamRowReportKind) => void
  /**
   * Per-assignments-key promise chain, so a migration cannot re-add a member a concurrent revoke just removed.
   * NOTE: in-process only; across processes only the Lua `eval` migration is atomic.
   */
  private _assignmentWriteLocks = new Map<string, Promise<unknown>>()
  private _migrateLegacyAssignments: boolean
  /** Whether this adapter has said that the server refuses `EVAL`; it says so once. */
  private _evalRefusedWarned = false
  /**
   * Whether the server has refused the `EVAL` of an attribute merge: then every later merge is GET and SET, and the
   * refusal was warned about once. Granting `+eval` takes a new adapter.
   */
  private _attributesEvalRefused = false
  /** No grant here has a window: a member holds a role and a scope only, and `assignRole` refuses the rest. */
  readonly storesGrantWindows: boolean = false

  /**
   * SECURITY: each option is read by name, a getter of a class included, and one the adapter does not know is refused
   * (`IAM_ENGINE_INVALID_CONFIG`, with `nearest`): up to 6.0.0 a tenant adapter given `prefix` for `keyPrefix` read and
   * wrote the root's keys.
   */
  constructor(options: IamRedis.IConfig<TClient>) {
    const config = iamReadOptions<IamRedis.IConfig<TClient>>(options, REDIS_OPTIONS, refuseRedisOptions)
    this._client = config.client
    this._prefix = config.keyPrefix ?? ''
    // SECURITY: `${p}assignments:*` is what an adapter at `p` sweeps in deleteRole, so a prefix holding `assignments:`
    // put every key of this adapter in the sweep of the adapter at the part before: a root at `iam:` took the bans of a
    // tenant at `iam:assignments:`.
    if (typeof this._prefix === 'string' && this._prefix.includes('assignments:')) {
      throwIamError('IAM_ENGINE_INVALID_CONFIG', {
        constraint: 'a prefix with no "assignments:" in it, which another adapter\'s deleteRole would sweep',
        field: 'keyPrefix',
        got: 'a prefix holding "assignments:"',
      })
    }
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
    // SECURITY: up to 6.0.0 the later of two equal keys won with no report, so a deny's `effect` given twice could read
    // as an allow.
    const twice = iamDuplicateJsonKey(raw)
    if (twice !== null) {
      const detail = iamDuplicateKeyReport(twice)
      this._reportPolicyError(new Error(`Invalid policy "${rowId}": ${detail}`), rowId)
      throw iamUnreadablePolicy('redis', rowId, detail)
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
    const twice = iamDuplicateJsonKey(raw)
    if (twice !== null) {
      const detail = iamDuplicateKeyReport(twice)
      this._reportPolicyError(new Error(`Invalid role "${rowId}": ${detail}`), rowId)
      throw iamUnreadableRole('redis', rowId, detail)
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

  /**
   * The hash of each policy's place in the order it was saved: field the policy id, value its place from 1.
   * SECURITY: under `policyCombine: 'first-applicable'` the first policy that applies decides. ioredis builds the
   * HGETALL reply as an object, which lists whole-number fields first, and a real server answers a hash too large for
   * a listpack in hash-table order. So a policy `2024` saved after a deny was listed before it, and its allow won.
   */
  private _policyOrderKey(): string {
    return `${this._prefix}policy-order`
  }

  /**
   * Saves a policy and gives it its place, in one step: KEYS[1] the policies hash, KEYS[2] the order hash, ARGV[1] the
   * id, ARGV[2] the row. A policy not stored yet loses any place a delete left for its id. Then every stored policy
   * without a place, saved by 6.0.0 and this one included, gets the next one, in the order an object lists the fields (whole-number ids
   * first, ascending, then the rest as HKEYS answers), which is how 6.0.0 listed them. Then the row is written, and a
   * new policy takes the next place; one saved again keeps its own. Places are whole numbers from 1; one that is not is
   * passed over, and `listPolicies` refuses it.
   * NOTE: Redis does not undo a script that fails part way, so the writes go in the order that leaves the least wrong:
   * the older policies are placed before the new row is written, and the new row is placed last.
   */
  private static readonly _SAVE_POLICY = `local policies, order, id = KEYS[1], KEYS[2], ARGV[1]
local function placeOf(held)
  local at = tonumber(held)
  if at ~= nil and at == math.floor(at) and at >= 1 and at < 9007199254740991 then return at end
  return nil
end
if redis.call('HEXISTS', policies, id) == 0 then redis.call('HDEL', order, id) end
local nextPlace = 1
for _, held in ipairs(redis.call('HVALS', order)) do
  local at = placeOf(held)
  if at ~= nil and at >= nextPlace then nextPlace = at + 1 end
end
local indices, rest = {}, {}
for _, field in ipairs(redis.call('HKEYS', policies)) do
  if redis.call('HEXISTS', order, field) == 0 then
    if (field == '0' or string.match(field, '^[1-9]%d*$')) and #field <= 10 and tonumber(field) <= 4294967294 then
      table.insert(indices, field)
    else
      table.insert(rest, field)
    end
  end
end
table.sort(indices, function(a, b) return tonumber(a) < tonumber(b) end)
for _, list in ipairs({ indices, rest }) do
  for _, field in ipairs(list) do
    redis.call('HSET', order, field, string.format('%d', nextPlace))
    nextPlace = nextPlace + 1
  end
end
redis.call('HSET', policies, id, ARGV[2])
if redis.call('HEXISTS', order, id) == 0 then redis.call('HSET', order, id, string.format('%d', nextPlace)) end
return 1`

  /** Deletes a policy and its place in one step: KEYS[1] the policies hash, KEYS[2] the order hash, ARGV[1] the id. */
  private static readonly _DELETE_POLICY = `redis.call('HDEL', KEYS[1], ARGV[1])
redis.call('HDEL', KEYS[2], ARGV[1])
return 1`

  /**
   * Runs one of the policy scripts over the policies and order hashes; `false` when it could not run, so nothing was
   * written and the caller takes the slow way. That is a client without `eval`, a server that refuses `EVAL`, and a
   * Cluster where the two hashes are in different slots: put a hash tag in `keyPrefix`, such as `{iam}:`, to keep them
   * in one.
   */
  private async _policyScript(script: string, ...args: string[]): Promise<boolean> {
    const evalFn = this._client.eval
    if (evalFn === undefined) return false
    const policies = this._policiesKey()
    const order = this._policyOrderKey()
    const ioredis = asIoredis(this._client)
    if (ioredis?.isCluster) {
      const clientPrefix = ioredis.options.keyPrefix ?? ''
      if (typeof clientPrefix !== 'string' || !sameSlot(clientPrefix + policies, clientPrefix + order)) return false
    }
    try {
      await evalFn.call(this._client, script, 2, policies, order, ...args)
      return true
    } catch (error) {
      if (isEvalRefused(error) || isCrossSlot(error)) return false
      throw error
    }
  }

  /**
   * {@link _SAVE_POLICY} as separate commands, one save at a time in this process, for a client that cannot run it.
   * WARN: another process can land between the commands, so two saves at once from two processes can give two
   * policies one place, or move a policy both create to the end. Under first-applicable with more than one writer,
   * give the client `eval`.
   */
  private _savePolicySlowly(id: string, raw: string): Promise<void> {
    const orderKey = this._policyOrderKey()
    return this._runSerialised(orderKey, async () => {
      const stored = await this._latestHashKeys(this._policiesKey())
      const places = new Map(await this._latestHashEntries(orderKey))
      if (!stored.includes(id) && places.has(id)) {
        await this._client.hdel(orderKey, id)
        places.delete(id)
      }
      let next = 1
      for (const place of places.values()) {
        const at = Number(place)
        if (Number.isSafeInteger(at) && at >= next) next = at + 1
      }
      // The order HGETALL lists them in, which builds an object from the server's order, as 6.0.0 listed them.
      for (const legacy of Object.keys(Object.fromEntries(stored.map((field) => [field, 0])))) {
        if (places.has(legacy)) continue
        places.set(legacy, String(next))
        await this._client.hset(orderKey, legacy, String(next++))
      }
      const created = (await this._client.hset(this._policiesKey(), id, raw)) > 0
      // Created by this write, it goes last, over any place. Reported as there already, it keeps a place it has.
      if (!created && (places.has(id) || (await this._latestField(orderKey, id)) !== null)) return
      await this._client.hset(orderKey, id, String(next))
    })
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
    return `${this._prefix}assignments:${asKeptAsUtf8(subjectId)}`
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
   * One-call Lua scripts for the reads a write depends on. ioredis never sends `EVAL` to a replica, whatever
   * `scaleReads` says, so each is answered by the master of its key, which has every write.
   */
  private static readonly _LATEST = {
    field: `return redis.call('HGET', KEYS[1], ARGV[1])`,
    fields: `return redis.call('HKEYS', KEYS[1])`,
    hash: `return redis.call('HGETALL', KEYS[1])`,
    members: `return redis.call('SMEMBERS', KEYS[1])`,
    value: `return redis.call('GET', KEYS[1])`,
  } as const

  /**
   * Runs one of the {@link IamRedisAdapter._LATEST} scripts on the master of `key`.
   * SECURITY: a client that reads from replicas and has no `eval` is refused. Reading a replica instead could build the
   * write on a state that is gone.
   */
  private async _onMaster(script: string, key: string, ...args: string[]): Promise<unknown> {
    const evalFn = this._client.eval
    if (evalFn === undefined) {
      throw new Error(
        'IamRedisAdapter: this Cluster client reads from replicas (its scaleReads is not "master") and has no eval, ' +
          'so a read that a write depends on cannot be sent to the master.',
      )
    }
    return evalFn.call(this._client, script, 1, key, ...args)
  }

  /**
   * The reads below come before a write that depends on them, so they must see every write before them.
   * SECURITY: an ioredis `Cluster` whose `scaleReads` is not `'master'` sends a read-only command to a replica, and a
   * replica that is behind answers with the state before the latest writes. Read there, the `deleteRole` sweep missed
   * the newest grants, `assignRole` found a role deleted a moment ago, `revokeRole` without a scope left the newest
   * grant, and the inherits rewrite and the attribute merge wrote an older version back. On such a client these reads
   * go to the master instead.
   */
  private async _latestMembers(key: string): Promise<string[]> {
    if (!readsFromReplicas(this._client)) return this._client.smembers(key)
    const reply = await this._onMaster(IamRedisAdapter._LATEST.members, key)
    if (!isStringList(reply)) throw unreadableReply('SMEMBERS')
    return reply
  }

  private async _latestField(key: string, field: string): Promise<string | null> {
    if (!readsFromReplicas(this._client)) return this._client.hget(key, field)
    const reply = await this._onMaster(IamRedisAdapter._LATEST.field, key, field)
    if (reply !== null && typeof reply !== 'string') throw unreadableReply('HGET')
    return reply
  }

  private async _latestHashKeys(key: string): Promise<string[]> {
    if (!readsFromReplicas(this._client)) return this._client.hkeys(key)
    const reply = await this._onMaster(IamRedisAdapter._LATEST.fields, key)
    if (!isStringList(reply)) throw unreadableReply('HKEYS')
    return reply
  }

  /** `HGETALL` as `[field, value]` pairs, which Lua answers as one flat list. */
  private async _latestHashEntries(key: string): Promise<Array<[string, string]>> {
    if (!readsFromReplicas(this._client)) return Object.entries(await this._client.hgetall(key))
    const flat = await this._onMaster(IamRedisAdapter._LATEST.hash, key)
    if (!isStringList(flat) || flat.length % 2 !== 0) throw unreadableReply('HGETALL')
    const entries: Array<[string, string]> = []
    for (let i = 0; i < flat.length; i += 2) entries.push([flat[i] as string, flat[i + 1] as string])
    return entries
  }

  private async _latestValue(key: string): Promise<string | null> {
    if (!readsFromReplicas(this._client)) return this._client.get(key)
    const reply = await this._onMaster(IamRedisAdapter._LATEST.value, key)
    if (reply !== null && typeof reply !== 'string') throw unreadableReply('GET')
    return reply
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
  /**
   * Lists every stored policy in the order it was saved; throws if any row, or its place, is unreadable.
   * NOTE: policies with no place, all of them when only 6.0.0 wrote the store, list after the placed ones in the order
   * HGETALL answers, which is how 6.0.0 listed them.
   */
  async listPolicies(_opts?: IamAdapter.IReadOptions): Promise<AccessControl.IPolicy<TAction, TResource, TRole>[]> {
    const [entries, places] = await Promise.all([
      this._client.hgetall(this._policiesKey()),
      this._client.hgetall(this._policyOrderKey()),
    ])
    const placed: Array<{ at: number; rowId: string; raw: string }> = []
    const unplaced: Array<{ rowId: string; raw: string }> = []
    for (const [rowId, raw] of Object.entries(entries)) {
      const place = Object.hasOwn(places, rowId) ? places[rowId] : undefined
      if (place === undefined) {
        unplaced.push({ raw, rowId })
        continue
      }
      const at = Number(place)
      if (!Number.isSafeInteger(at) || at < 1 || String(at) !== place) {
        // SECURITY: the order decides under first-applicable, so a place that cannot be read is not guessed at.
        const detail = `its place in the policy order is ${JSON.stringify(place)}, not a whole number from 1`
        this._reportPolicyError(new Error(`Invalid policy "${rowId}": ${detail}`), rowId)
        throw iamUnreadablePolicy('redis', rowId, detail)
      }
      placed.push({ at, raw, rowId })
    }
    // A stable sort, so two policies given one place by saves at the same moment keep HGETALL's order.
    placed.sort((a, b) => a.at - b.at)
    return [...placed, ...unplaced].map(({ raw, rowId }) => this._policyAt(rowId, raw))
  }

  /** Fetches a policy by id, or `null` when absent; throws if the row is unreadable. */
  async getPolicy(
    id: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<AccessControl.IPolicy<TAction, TResource, TRole> | null> {
    const value = await this._client.hget(this._policiesKey(), id)
    if (value === null) return null
    // A field is kept as UTF-8, so such an id reaches the row of its U+FFFD form, which it does not name.
    if (LONE_SURROGATE.test(id) && this._safeParsePolicy(value, id).id === asKeptAsUtf8(id)) return null
    return this._policyAt(id, value)
  }

  /** Stores or overwrites a policy under its id. Refuses text that is not well-formed, which Redis cannot keep. */
  async savePolicy(p: AccessControl.IPolicy<TAction, TResource, TRole>): Promise<void> {
    const row = iamSavablePolicyCopy('redis', p)
    const raw = JSON.stringify(row)
    // SECURITY: the place decides under first-applicable. Given in steps, a replica that was behind or two writers at
    // once gave two policies one place, a failure part way left older policies with none, and a place a delete left
    // behind put a policy created again ahead of those saved after it. So it is one script with the row.
    if (await this._policyScript(IamRedisAdapter._SAVE_POLICY, row.id, raw)) return
    await this._savePolicySlowly(row.id, raw)
  }

  /** Removes a policy by id. */
  async deletePolicy(id: string): Promise<void> {
    if (await this._policyScript(IamRedisAdapter._DELETE_POLICY, id)) return
    await this._runSerialised(this._policyOrderKey(), async () => {
      await this._client.hdel(this._policiesKey(), id)
      // NOTE: the row goes first. A place left behind, when this fails between the two, is passed over by
      // `listPolicies`, and a policy saved again under the id goes last all the same. Its place gone first, a failure
      // left the policy listed after the others, a deny after the allows.
      await this._client.hdel(this._policyOrderKey(), id)
    })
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
    if (LONE_SURROGATE.test(id) && this._safeParseRole(value, id).id === asKeptAsUtf8(id)) return null
    return this._roleAt(id, value)
  }

  /** Stores or overwrites a role under its id. Refuses text that is not well-formed, which Redis cannot keep. */
  async saveRole(r: AccessControl.IRole<TAction, TResource, TRole, TScope>): Promise<void> {
    const row = iamSavableRoleCopy('redis', r)
    await this._client.hset(this._rolesKey(), row.id, JSON.stringify(row))
  }

  /**
   * Removes a role, every grant naming it (a sweep of every assignment set) and every `inherits` edge pointing at it.
   * SECURITY: a kept orphan grant or edge would be held again by its old subjects if the id is recreated.
   */
  async deleteRole(id: string): Promise<void> {
    await this._client.hdel(this._rolesKey(), id)
    // SECURITY: the edges go first, and the grants go whatever the rewrite did. With the edges left in place while the
    // sweep walked the keyspace, a role saved again under the id meanwhile went to everyone holding a role that
    // inherited the old one. A rewrite that throws must not stop the sweep: up to 6.0.0 it did, and every grant of the
    // deleted role went back to its holders with the id. When both fail, the sweep's error is thrown.
    let rewrite: { error: unknown } | undefined
    try {
      await this._disinheritEverywhere(id)
    } catch (error) {
      rewrite = { error }
    }
    // A grant reads back as Redis keeps it, with U+FFFD for each lone surrogate, so it is looked for in that form.
    await this._revokeEverywhere(asKeptAsUtf8(id))
    if (rewrite !== undefined) throw rewrite.error
  }

  /**
   * Rewrites every role that inherits `deletedId` without that edge. A row it cannot read or write does not stop the
   * others; the first error is thrown once they are done.
   * NOTE: an edge names a role as its JSON keeps it and the field as Redis keeps it, so `r\uD800` in `inherits` is
   * the role `r\uFFFD` a UI shows. Both are compared as Redis keeps them, so a delete by either form takes the edge.
   */
  private async _disinheritEverywhere(deletedId: string): Promise<void> {
    let failure: { error: unknown } | undefined
    for (const [rowId, raw] of await this._latestHashEntries(this._rolesKey())) {
      try {
        await this._disinherit(rowId, raw, deletedId)
      } catch (error) {
        failure ??= { error }
      }
    }
    if (failure !== undefined) throw failure.error
  }

  /**
   * Writes role `rowId` back without its edge to `deletedId`, over the row as it was read and nothing newer.
   * SECURITY: the rows are read once for the whole rewrite. Writing a copy back over a `saveRole` made since undid it,
   * a permission it took away included, and over a role deleted since stored it again. A row that changed is rewritten
   * from what it holds now, a bounded number of times.
   */
  private async _disinherit(rowId: string, read: string, deletedId: string): Promise<void> {
    let raw: string | null = read
    for (let tries = 0; raw !== null; tries++) {
      const stripped = iamRoleWithoutInherit(this._safeParseRole(raw, rowId), deletedId, asKeptAsUtf8)
      if (stripped === null) return
      if (tries === REWRITE_TRIES) {
        this._reportPolicyError(
          new Error(
            `the role was deleted but role "${rowId}" may still inherit it: that row changed before each of ` +
              `${REWRITE_TRIES} writes. Call deleteRole again.`,
          ),
          `roles:${deletedId}`,
          'sweep',
        )
        throw new Error(
          `IamRedisAdapter: role "${rowId}" changed before each of ${REWRITE_TRIES} writes that would take away its ` +
            `inherits edge to "${deletedId}"`,
        )
      }
      const next = JSON.stringify(stripped)
      let outcome: SetOutcome
      try {
        outcome = await this._setFieldIfHeld(this._rolesKey(), rowId, raw, next)
      } catch (error) {
        // A write that fails leaves the edge as the other failed rewrites do, so it is reported as they are.
        this._reportPolicyError(
          new Error(
            `the role was deleted but role "${rowId}" may still inherit it: its row could not be written ` +
              `(${serverWords(error)}). Call deleteRole again once that is fixed.`,
          ),
          `roles:${deletedId}`,
          'sweep',
        )
        throw error
      }
      if (outcome.written) {
        if (outcome.created) await this._removeStoredAgain(rowId, next, deletedId)
        return
      }
      // SECURITY: Lua compares the bytes Redis keeps, the client what it decoded. A row that is not UTF-8, written by
      // another client, reads back the same while it never compares equal, so it is not written. Taken for a write,
      // it would keep its edge to the deleted role, and nothing would say so.
      if (outcome.held === raw) {
        this._reportPolicyError(
          new Error(
            `the role was deleted but role "${rowId}" may still inherit it: that row does not read back as it is ` +
              'stored, so it was not written. Save that role again, then call deleteRole again.',
          ),
          `roles:${deletedId}`,
          'sweep',
        )
        throw new Error(
          `IamRedisAdapter: role "${rowId}" does not read back as it is stored, so its inherits edge to ` +
            `"${deletedId}" was not taken away`,
        )
      }
      raw = outcome.held
    }
  }

  /**
   * Sets `field` of hash `key` to `next` only while it holds `expected`. Answers whether it did, and if not what the
   * field holds now, `null` once it is gone.
   * SECURITY: with `eval`, one Lua script, so no write lands between the compare and the set. Without it, or when the
   * server refuses the script, the field is read again just before the set, and a write landing between those two
   * commands is still overwritten.
   */
  private async _setFieldIfHeld(key: string, field: string, expected: string, next: string): Promise<SetOutcome> {
    const evalFn = this._client.eval
    if (evalFn === undefined) return this._setFieldIfReadAgain(key, field, expected, next)
    let reply: unknown
    try {
      reply = await evalFn.call(this._client, IamRedisAdapter._SET_IF_HELD_LUA, 1, key, field, expected, next)
    } catch (error) {
      // Up to 6.0.0 deleteRole sent no EVAL here, so a patch must not make it need `+eval`: a server that refuses the
      // script gets the write a client without `eval` gets. It is tried again each time, so granting `+eval` is enough.
      if (!isEvalRefused(error)) throw error
      const outcome = await this._setFieldIfReadAgain(key, field, expected, next)
      this._warnEvalRefused(error)
      return outcome
    }
    // The script writes only over a field that holds what was read, so it never creates one.
    if (reply === 1) return { created: false, written: true }
    if (reply !== null && typeof reply !== 'string') throw unreadableReply('EVAL')
    return { held: reply, written: false }
  }

  /**
   * {@link _setFieldIfHeld} without `eval`: the field is read again just before the `HSET`, which leaves a race. A
   * field deleted between the two is created by the `HSET`, which answers 1 then, so the outcome says so.
   */
  private async _setFieldIfReadAgain(key: string, field: string, expected: string, next: string): Promise<SetOutcome> {
    const held = await this._latestField(key, field)
    if (held !== expected) return { held, written: false }
    const created = (await this._client.hset(key, field, next)) === 1
    return { created, written: true }
  }

  /**
   * Role `rowId` was deleted between the read again and the `HSET` of {@link _setFieldIfReadAgain}, so that write
   * stored it again, its permissions included. It is removed again while it holds what was written, and reported
   * either way.
   * NOTE: without `eval` the check and the `HDEL` are two commands, so a `saveRole` of that role that lands between
   * them is removed with it.
   */
  private async _removeStoredAgain(rowId: string, written: string, deletedId: string): Promise<void> {
    const key = this._rolesKey()
    const happened = `role "${rowId}" was deleted while its edge to this role was taken away, and that write`
    let kept: boolean
    try {
      const held = await this._latestField(key, rowId)
      kept = held !== null && held !== written
      if (held === written) await this._client.hdel(key, rowId)
    } catch (error) {
      this._reportPolicyError(
        new Error(
          `${happened} stored it again. It could not be removed again (${serverWords(error)}): delete it again.`,
        ),
        `roles:${deletedId}`,
        'sweep',
      )
      throw error
    }
    this._reportPolicyError(
      new Error(
        kept
          ? `${happened} stored it again. It has changed since, so it was kept: delete it again unless that ` +
              'was a save meant to stand.'
          : `${happened} stored it again for a moment: it was removed again.`,
      ),
      `roles:${deletedId}`,
      'sweep',
    )
  }

  private _warnEvalRefused(error: unknown): void {
    if (this._evalRefusedWarned) return
    this._evalRefusedWarned = true
    console.warn(
      `[@gentleduck/iam:redis] the server refused EVAL (${serverWords(error)}), so deleteRole writes each role ` +
        'that inherits the deleted one back by reading it again just before the HSET. A saveRole of that role that ' +
        'lands between those two commands is lost, and a deleteRole of it there stores it again for a moment, until ' +
        'the adapter removes it again and reports it. Grant the Redis user +eval to close those races.',
    )
  }

  /**
   * `SET KEYS[1] ARGV[3]` only while the key holds `ARGV[2]`, or, when `ARGV[1]` is `'0'`, only while it is absent;
   * answers 1 when it set it, else 0.
   */
  private static readonly _SET_VALUE_IF_HELD_LUA = `local held = redis.call('GET', KEYS[1])
if ARGV[1] == '0' then
  if held then return 0 end
elseif held ~= ARGV[2] then
  return 0
end
redis.call('SET', KEYS[1], ARGV[3])
return 1`

  /**
   * `HSET KEYS[1] ARGV[1] ARGV[3]` only while that field holds `ARGV[2]`; answers 1 when it set it, else what the field
   * holds, nil when absent.
   * NOTE: the answer says whether it wrote, not what the field held, because a field whose bytes are not UTF-8 never
   * equals `ARGV[2]` yet reads back the same as it.
   */
  private static readonly _SET_IF_HELD_LUA = `
    local held = redis.call('HGET', KEYS[1], ARGV[1])
    if held == ARGV[2] then
      redis.call('HSET', KEYS[1], ARGV[1], ARGV[3])
      return 1
    end
    return held
  `

  /**
   * Drops every assignment naming `roleId`, scoped and global, for every subject, on every node.
   * NOTE: each key is serialised because the read, filter and `SREM` are separate commands. A node that cannot be
   * listed, a listing that stops part way and a set that cannot be read or written stop nothing else: the call rejects
   * with the first error once the rest is swept. Doubts and the sets left are reported after the sweep, so a throwing
   * `onPolicyError` cannot cut it short, and before that error, so it cannot skip them.
   */
  private async _revokeEverywhere(roleId: string): Promise<void> {
    const doubts: string[] = []
    const listers = this._assignmentListers(doubts)
    if (listers === null) {
      this._reportPolicyError(
        new Error(
          'the role was deleted but its grants were not: this client exposes no `keys`, ' +
            'so the assignment sets cannot be enumerated. Revoke them explicitly, or pass a ' +
            'client (ioredis, node-redis v4+) that implements it.',
        ),
        `roles:${roleId}`,
        'sweep',
      )
      return
    }
    let failure: { error: unknown } | undefined
    const left: string[] = []
    let leftBecause = ''
    try {
      for (const list of listers) {
        let listing: IListing
        try {
          listing = await list()
        } catch (error) {
          listing = { failure: { error }, names: [] }
        }
        if (listing.failure !== undefined) {
          failure ??= listing.failure
          doubts.push(`the assignment sets could not all be listed (${toErrorMessage(listing.failure.error)})`)
        }
        // SECURITY: one set it cannot read or write, such as another app's string key under the same prefix, must not
        // stop the sweep. Up to 6.0.0 it did, and every set after it kept its grants of the deleted role.
        for (const key of listing.names) {
          try {
            await this._runSerialised(key, async () => {
              const stale = (await this._latestMembers(key)).filter((m) => this._decodeAssignment(m).role === roleId)
              if (stale.length === 0) return
              await this._client.srem(key, ...stale)
            })
          } catch (error) {
            failure ??= { error }
            if (left.length === 0) leftBecause = toErrorMessage(error)
            left.push(key)
          }
        }
      }
    } finally {
      if (left.length > 0) doubts.push(unsweptSets(left, leftBecause))
      for (const doubt of doubts) {
        this._reportPolicyError(
          new Error(
            `the role was deleted but some of its grants may not have been: ${doubt}. ` +
              'Revoke them explicitly, or call deleteRole again once that is fixed.',
          ),
          `roles:${roleId}`,
          'sweep',
        )
      }
    }
    if (failure !== undefined) throw failure.error
  }

  /**
   * One lister per node that holds assignment sets, each answering the names the client's own commands take.
   * Returns `null` for a client with no way to list keys at all, and adds to `doubts` whatever leaves the sweep unsure
   * that it saw every node and every key.
   * SECURITY: a set no lister reaches keeps its grants of the deleted role, and they come back with the id.
   */
  private _assignmentListers(doubts: string[]): Array<() => Promise<IListing>> | null {
    const ioredis = asIoredis(this._client)
    if (ioredis === null) {
      // A wrapper's `keys` names keys as its other methods take them, so the adapter's prefix is the whole pattern.
      const list = this._client.keys
      if (list === undefined) return null
      return [async () => ({ names: await list.call(this._client, `${globLiteral(this._prefix)}assignments:*`) })]
    }
    const clientPrefix = ioredis.options.keyPrefix ?? ''
    if (typeof clientPrefix !== 'string') {
      doubts.push('the client has a keyPrefix that is not a string, so the sweep cannot name the keys it would list')
      return []
    }
    // INFO: ioredis puts its own `keyPrefix` in front of every key a command takes, and not in front of a `SCAN` or
    // `KEYS` pattern. So the pattern carries it, and each name found loses it, since `SMEMBERS` and `SREM` add it again.
    const pattern = `${globLiteral(clientPrefix + this._prefix)}assignments:*`
    const unprefixed = (listing: IListing): IListing => ({
      ...listing,
      names: Array.from(listing.names, (n) => n.slice(clientPrefix.length)),
    })
    if (ioredis.isCluster) {
      // `Cluster` sends a command without a key to one master, so each master is scanned through its own client.
      return clusterMasters(ioredis, doubts).map(
        (master) => async () => unprefixed(await scanAll(master, pattern, doubts)),
      )
    }
    if (canScan(ioredis)) return [async () => unprefixed(await scanAll(ioredis, pattern, doubts))]
    const list = this._client.keys
    if (list === undefined) return null
    return [async () => unprefixed({ names: await list.call(this._client, pattern) })]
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

  /**
   * Whether a role is stored under `roleId`, as last written. `hget`, not `hexists`, so the client interface needs no
   * other method.
   */
  private async _roleStored(roleId: string): Promise<boolean> {
    return (await this._latestField(this._rolesKey(), roleId)) !== null
  }

  /** Revokes a role grant; without `scope`, removes the role in every scope and globally. */
  async revokeRole(subjectId: string, roleId: TRole, scope?: TScope): Promise<void> {
    iamAssertAssignableScope('redis', scope, 'lookup')
    // A grant of an id that is not well-formed reads back with U+FFFD in its place, so it is looked for in that form.
    // SECURITY: such a grant can always be taken away, though it can no longer be made.
    if (LONE_SURROGATE.test(roleId)) {
      return this.revokeRole(subjectId, iamAsRoleLiteral<TRole>(asKeptAsUtf8(roleId)), scope)
    }
    const key = this._assignmentsKeyToRemoveFrom(subjectId)
    // Serialised so a racing migration cannot SADD the migrated member after this SREM.
    // SECURITY: a revoke under another spelling of a grant the subject holds removed nothing and said nothing, so it is
    // refused once it removed nothing. Another spelling of the subject is another key, which no SCAN is spent on.
    const refuseOtherSpelling = (members: readonly string[]) =>
      iamRefuseRevokeOfOtherSpelling(
        subjectId,
        members.map((m) => this._decodeAssignment(m)),
        roleId,
        scope,
      )
    await this._runSerialised(key, async () => {
      if (scope !== undefined) {
        // Also removes the legacy space-separated member, so a partially migrated set is cleaned in one call.
        const migrated = this._encodeAssignment(roleId, scope)
        const legacy = `${roleId} ${scope}`
        if ((await this._client.srem(key, migrated, legacy)) === 0) refuseOtherSpelling(await this._latestMembers(key))
        return
      }
      const members = await this._latestMembers(key)
      const targets = members.filter((m) => this._decodeAssignment(m).role === roleId)
      if (targets.length > 0) {
        await this._client.srem(key, ...targets)
      } else refuseOtherSpelling(members)
    })
  }

  /**
   * Moves the subject's grant of `roleId` at `fromScope` to `toScope`, and only that grant, in one Lua script on the
   * master. Answers `false`, writing nothing, when the subject holds no such grant.
   * SECURITY: up to 6.0.0 the engine moved a grant here as a revoke and a grant, after reads that follow `scaleReads`.
   * With no scope the revoke took the role at every scope, so a scoped ban a replica had not seen yet went with it.
   * Here the grant is taken away by its own members, in the script that adds the moved one.
   * SECURITY: without `eval`, or when the server refuses it, the move is refused with nothing written
   * (`IAM_ENGINE_SCOPE_MOVE_FAILED`, `reason: 'no-eval'`). In separate commands no order is safe: removed first, a
   * failed add lifted a ban with nothing to say so; added first, taking the add back once the old grant had gone could
   * remove the same grant another writer made meanwhile, and leaving it widens an allow. Give the client `eval` and its
   * Redis user `+eval`. Failing that, revoke the grant with its scope named, never with none, which takes the role at
   * every scope, a scoped ban included, and then grant it at the new scope; the moved grant then comes last in
   * `scopedRoles`.
   */
  async updateAssignmentScope(
    subjectId: string,
    roleId: TRole,
    fromScope: TScope | undefined,
    toScope: TScope | undefined,
  ): Promise<boolean> {
    iamAssertAssignableScope('redis', fromScope, 'lookup')
    iamAssertAssignableScope('redis', toScope)
    // As `assignRole`: Redis would keep the grant under another role or scope than the one named.
    if (LONE_SURROGATE.test(roleId)) throwIamError('IAM_REDIS_ASSIGNMENT_ENCODING_INVALID', { field: 'role' })
    if (toScope != null && LONE_SURROGATE.test(toScope)) {
      throwIamError('IAM_REDIS_ASSIGNMENT_ENCODING_INVALID', { field: 'scope' })
    }
    const target = this._encodeAssignment(roleId, toScope)
    // Every member this adapter reads as the grant: the current form, and the older ones it still decodes as it.
    const sources = [this._encodeAssignment(roleId, fromScope), roleId, `${roleId} ${fromScope ?? ''}`].filter(
      (member, i, all) => {
        if (all.indexOf(member) !== i) return false
        const decoded = this._decodeAssignment(member)
        return decoded.role === roleId && decoded.scope === fromScope
      },
    )
    const evalFn = this._client.eval
    if (evalFn === undefined) moveFailed('no-eval')
    iamAssertRoleExists('redis', await this._roleStored(roleId))
    const key = this._assignmentsKey(subjectId)
    const moved = await this._runSerialised(key, async () => {
      if (!(await this._moveMember(evalFn, key, target, sources))) return false
      // SECURITY: as in `assignRole`, a grant added while its role is deleted would outlive it.
      if (await this._roleStored(roleId)) return true
      await this._client.srem(key, target)
      return null
    })
    if (moved === null) iamAssertRoleExists('redis', false)
    return moved === true
  }

  /** Adds `target` to the set at `key` and takes `sources` away, when one of them is there; answers whether it did. */
  private async _moveMember(
    evalFn: NonNullable<IamRedis.ILike['eval']>,
    key: string,
    target: string,
    sources: readonly string[],
  ): Promise<boolean> {
    let reply: unknown
    try {
      reply = await evalFn.call(this._client, IamRedisAdapter._MOVE_MEMBER_LUA, 1, key, target, ...sources)
    } catch (error) {
      // Refused, the script ran nothing.
      if (isEvalRefused(error)) moveFailed('no-eval', error)
      throw error
    }
    if (reply === 0 || reply === 1) return reply === 1
    // SECURITY: only 0 or 1 says what the script did. It ran whole or not at all, so the subject holds one of the two.
    return moveFailed('unread', unreadableReply('EVAL'))
  }

  /**
   * When one of `ARGV[2..]` is in `KEYS[1]`: `SADD KEYS[1] ARGV[1]`, then `SREM` of the others. Answers 1 when it moved,
   * 0 when there was nothing to move. A grant already where it moves is left as it is.
   * SECURITY: the add comes first, so an error inside the script, which keeps what it wrote, cannot leave neither grant.
   */
  private static readonly _MOVE_MEMBER_LUA = `
    local held = false
    local stays = false
    for i = 2, #ARGV do
      if redis.call('SISMEMBER', KEYS[1], ARGV[i]) == 1 then
        held = true
        if ARGV[i] == ARGV[1] then
          stays = true
        end
      end
    end
    if not held then
      return 0
    end
    if stays then
      return 1
    end
    redis.call('SADD', KEYS[1], ARGV[1])
    for i = 2, #ARGV do
      if ARGV[i] ~= ARGV[1] then
        redis.call('SREM', KEYS[1], ARGV[i])
      end
    end
    return 1
  `

  /** Reads the subject's attributes, or `{}` when none are stored; throws on a corrupt blob. */
  async getSubjectAttributes(subjectId: string, _opts?: IamAdapter.IReadOptions): Promise<IamPrimitives.Attributes> {
    return this._parseAttributes(subjectId, await this._client.get(this._attrsKey(subjectId)))
  }

  /** The attributes a stored blob holds, or `{}` for none; reports and throws on a corrupt blob. */
  private _parseAttributes(subjectId: string, value: string | null): IamPrimitives.Attributes {
    if (value === null) return {}
    let parsed: unknown
    try {
      parsed = JSON.parse(value)
    } catch (err) {
      // SECURITY: corrupt is not empty; returning {} would strip the subject's attributes from every decision.
      this._reportPolicyError(toError(err), subjectId)
      throwIamError('IAM_ATTRIBUTES_CORRUPT', { adapter: 'redis', subjectId, reason: 'parse-failed' })
    }
    // SECURITY: up to 6.0.0 the later of two equal keys won with no report, so `{"banned":true,"banned":false}` read
    // as not banned.
    const twice = iamDuplicateJsonKey(value)
    if (twice !== null) {
      this._reportPolicyError(
        new Error(`Attributes for "${subjectId}" have a ${iamDuplicateKeyReport(twice)}`),
        subjectId,
      )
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

  /**
   * Shallow-merges `attrs` into the subject's stored attributes. A corrupt blob is repaired only by a patch that names
   * each key that does not read; any other patch onto it throws `IAM_ATTRIBUTES_CORRUPT`.
   */
  async setSubjectAttributes(subjectId: string, attrs: IamPrimitives.Attributes): Promise<void> {
    iamAssertAttributesParam('redis', subjectId, attrs)
    const key = this._attrsKey(subjectId)
    const evalFn = this._attributesEvalRefused ? undefined : this._client.eval
    if (evalFn !== undefined && (await this._setAttributesByScript(evalFn, subjectId, key, attrs))) return
    // WARN: without `eval`, a write landing between the GET and the SET is overwritten. Read here, just before the
    // SET, even after a refused script, so the merge is built on the bag as it is now.
    const raw = await this._latestValue(key)
    await this._client.set(key, JSON.stringify(this._mergedAttributes(subjectId, raw, attrs)))
  }

  /**
   * {@link setSubjectAttributes} with `eval`: the merge is written in one script only over the blob it was built on,
   * and built again from the new blob when another write landed between. `false` when the server refuses `EVAL`, so
   * nothing was written and the caller merges by GET and SET.
   * SECURITY: up to 6.0.0 the merge was GET, merge, SET, so a suspension another writer set in between, atomically as
   * redis.mdx advises, was overwritten by a merge built on the bag from before it. A blob the script never finds equal
   * to what this client read, as when its bytes are not UTF-8, is reported and refused, rather than tried forever or
   * written over blindly.
   */
  private async _setAttributesByScript(
    evalFn: NonNullable<IamRedis.ILike['eval']>,
    subjectId: string,
    key: string,
    attrs: IamPrimitives.Attributes,
  ): Promise<boolean> {
    let compared: string | null | undefined
    for (let attempt = 1; attempt <= MAX_ATTRIBUTE_WRITES; attempt++) {
      const raw = await this._latestValue(key)
      if (raw === compared) {
        const error = new Error(
          `IamRedisAdapter: the attributes of "${subjectId}" do not read back as they are stored, so ` +
            'setSubjectAttributes cannot tell whether another write landed and wrote nothing. Their bytes are most ' +
            'likely not UTF-8: repair the row.',
        )
        this._reportPolicyError(error, subjectId)
        throw error
      }
      const next = JSON.stringify(this._mergedAttributes(subjectId, raw, attrs))
      const held = raw === null ? ['0', ''] : ['1', raw]
      let reply: unknown
      try {
        reply = await evalFn.call(this._client, IamRedisAdapter._SET_VALUE_IF_HELD_LUA, 1, key, ...held, next)
      } catch (error) {
        if (!isEvalRefused(error)) throw error
        if (!this._attributesEvalRefused) this._warnAttributesEvalRefused(error)
        this._attributesEvalRefused = true
        return false
      }
      if (reply === 1) return true
      if (reply !== 0) throw unreadableReply('EVAL')
      compared = raw
    }
    throw new Error(
      "IamRedisAdapter: setSubjectAttributes found the subject's attributes changed by another write " +
        `${MAX_ATTRIBUTE_WRITES} times running, so it wrote nothing; try it again.`,
    )
  }

  /**
   * The bag `raw`, the stored blob, becomes once `attrs` is merged into it.
   * SECURITY: a read failure throws, since merging into a bag nobody read would replace it. Up to 6.0.0 a corrupt
   * blob merged as `{}`, so a `suspended` beside a key that did not read was dropped and the subject let in. Now only
   * a bag that parses, with no key given twice, can be repaired, by a write that names each key that does not read;
   * the rest of the bag is kept. Any other write onto a corrupt blob is refused, and the row is repaired by hand.
   * Matched by code, not `instanceof`, so a duplicated package copy of IamError still matches.
   */
  private _mergedAttributes(
    subjectId: string,
    raw: string | null,
    attrs: IamPrimitives.Attributes,
  ): IamPrimitives.Attributes {
    let existing: IamPrimitives.Attributes
    try {
      existing = this._parseAttributes(subjectId, raw)
    } catch (err) {
      if (!hasIamErrorCode(err, 'IAM_ATTRIBUTES_CORRUPT')) throw err
      // `not-object` comes only after a parse that found no key twice, so `raw` parses here.
      const kept =
        err.meta.reason === 'not-object' && raw !== null ? iamRepairableAttributes(JSON.parse(raw), attrs) : null
      if (kept === null) throw err
      existing = kept
    }
    return { ...existing, ...attrs }
  }

  /** Says that the server refused `EVAL`, so attribute merges are GET and SET from now on, with the race that leaves. */
  private _warnAttributesEvalRefused(error: unknown): void {
    console.warn(
      `[@gentleduck/iam:redis] the server refused EVAL (${serverWords(error)}), so setSubjectAttributes merges by ` +
        'GET and SET. A write to the same subject that lands between the two is overwritten, a suspension set by ' +
        'another writer included. Grant the Redis user +eval, and restart, to close that race.',
    )
  }
}

/** How many times {@link IamRedisAdapter.setSubjectAttributes} builds its merge again when another write landed. */
const MAX_ATTRIBUTE_WRITES = 5

/**
 * Escapes Redis `KEYS` glob metacharacters (`\` is the escape) so `keyPrefix` matches as literal text.
 * SECURITY: a raw `app[1]:` prefix would miss its own keys and sweep grants in the `app1:` namespace instead.
 */
function globLiteral(text: string): string {
  return text.replace(/[\\*?[\]]/g, (ch) => `\\${ch}`)
}

/**
 * What the sweep reads of an ioredis `Redis` or `Cluster`. A wrapper has neither `isCluster` nor `options`, which is how
 * the two are told apart.
 */
interface IIoredisShape {
  readonly isCluster: boolean
  readonly options: {
    readonly keyPrefix?: unknown
    readonly host?: unknown
    readonly port?: unknown
    /** On a `Cluster`, where read-only commands go: `'master'` (the default), `'slave'`, `'all'`, or a function. */
    readonly scaleReads?: unknown
  }
  /** On a `Cluster`, each of the 16384 slots as `[master, ...replicas]`, each one `host:port`. */
  readonly slots?: unknown
  nodes?(role: 'master'): unknown
  scan?(cursor: string, matchToken: 'MATCH', pattern: string, countToken: 'COUNT', count: number): Promise<unknown>
}

type IScannable = IIoredisShape & Required<Pick<IIoredisShape, 'scan'>>

/** How many keys one `SCAN` call looks at. A hint, so each call stays short and the server serves others between. */
const SCAN_COUNT = 1000
const CLUSTER_SLOTS = 16384

/** `client` as ioredis, or `null` when it is anything else, a wrapper included. */
function asIoredis(client: unknown): IIoredisShape | null {
  if (typeof client !== 'object' || client === null) return null
  const { isCluster, options } = client as { isCluster?: unknown; options?: unknown }
  if (typeof isCluster !== 'boolean' || typeof options !== 'object' || options === null) return null
  return client as IIoredisShape
}

function canScan(node: IIoredisShape): node is IScannable {
  return typeof node.scan === 'function'
}

/**
 * Whether `client` is an ioredis `Cluster` that sends read-only commands to replicas, which may be behind their
 * masters. ioredis reads from masters when `scaleReads` is `'master'` or not set.
 */
function readsFromReplicas(client: unknown): boolean {
  const ioredis = asIoredis(client)
  if (ioredis === null || !ioredis.isCluster) return false
  const { scaleReads } = ioredis.options
  return scaleReads !== undefined && scaleReads !== 'master'
}

function isStringList(reply: unknown): reply is string[] {
  return Array.isArray(reply) && reply.every((item) => typeof item === 'string')
}

/** A read from the master that answered in a shape no Redis answers with, so the write that needed it does not run. */
/**
 * Throws `IAM_ENGINE_SCOPE_MOVE_FAILED`, with `cause` under it. `'no-eval'`: the move needs `eval`, and nothing was
 * written. `'unread'`: the move script's reply could not be read; the subject holds the old grant or the new one.
 */
function moveFailed(reason: 'no-eval' | 'unread', cause?: unknown): never {
  const error = fail('IAM_ENGINE_SCOPE_MOVE_FAILED', { reason })
  if (cause !== undefined) error.cause = cause
  throw error
}

function unreadableReply(command: string): Error {
  return new Error(`IamRedisAdapter: ${command} on the master answered in a shape this adapter does not read`)
}

/**
 * The masters of an ioredis `Cluster` that can be scanned, each through its own client.
 * SECURITY: a master missing from the list holds sets nobody sweeps. That is the state after its connection ended, so a
 * slot the client's own map gives to a master outside the list is a doubt.
 */
function clusterMasters(cluster: IIoredisShape, doubts: string[]): IScannable[] {
  const listed: unknown = typeof cluster.nodes === 'function' ? cluster.nodes('master') : undefined
  if (!Array.isArray(listed)) {
    doubts.push('the cluster client does not list its masters')
    return []
  }
  const masters: IScannable[] = []
  const owners = new Set<string>()
  for (const node of listed) {
    const master = asIoredis(node)
    if (master === null || !canScan(master)) continue
    masters.push(master)
    owners.add(`${String(master.options.host)}:${String(master.options.port)}`)
  }
  if (!coversEverySlot(cluster.slots, owners)) doubts.push('some slots belong to no master the cluster client can scan')
  return masters
}

/** Whether the master that `slots` names for every slot is one of `owners`. */
function coversEverySlot(slots: unknown, owners: ReadonlySet<string>): boolean {
  if (!Array.isArray(slots)) return false
  for (let slot = 0; slot < CLUSTER_SLOTS; slot++) {
    const entry: unknown = slots[slot]
    const master: unknown = Array.isArray(entry) ? entry[0] : undefined
    if (typeof master !== 'string' || !owners.has(master)) return false
  }
  return true
}

/**
 * Every key on `node` that `pattern` matches, through `SCAN`, which unlike `KEYS` does not hold the server for the whole
 * keyspace. A key there for the whole walk is answered at least once; the set drops the repeats.
 * SECURITY: a `SCAN` that fails part way still answers the keys its earlier pages found. Thrown away with the error, as
 * up to 6.0.0, they kept their grants of the deleted role.
 */
async function scanAll(node: IScannable, pattern: string, doubts: string[]): Promise<IListing> {
  const found = new Set<string>()
  let cursor = '0'
  try {
    do {
      const reply = await node.scan(cursor, 'MATCH', pattern, 'COUNT', SCAN_COUNT)
      if (!isScanReply(reply)) {
        doubts.push('SCAN answered in a shape this adapter does not read')
        return { names: found }
      }
      cursor = reply[0]
      for (const name of reply[1]) found.add(name)
    } while (cursor !== '0')
  } catch (error) {
    return { failure: { error }, names: found }
  }
  return { names: found }
}

/** What one lister found: the names it answered and, when it could not finish, why. */
interface IListing {
  readonly names: Iterable<string>
  readonly failure?: { readonly error: unknown }
}

/** How many of the sets it could not sweep a report names; the count covers the rest. */
const UNSWEPT_NAMED = 10

/** The doubt for the sets the sweep could not read or write, named up to {@link UNSWEPT_NAMED}, with the first error. */
function unsweptSets(left: readonly string[], firstError: string): string {
  const named = left.slice(0, UNSWEPT_NAMED).join(', ')
  const rest = left.length > UNSWEPT_NAMED ? ` and ${left.length - UNSWEPT_NAMED} more` : ''
  const sets = left.length === 1 ? 'an assignment set' : `${left.length} assignment sets`
  return `${sets} could not be swept (${firstError}): ${named}${rest}`
}

/** How many times the inherits rewrite writes one role row back before it gives up on a row that keeps changing. */
const REWRITE_TRIES = 5

/**
 * What a compare-and-set did: wrote, and whether that created the field, or found the field holding something else,
 * `null` once it is gone.
 */
type SetOutcome =
  | { readonly written: true; readonly created: boolean }
  | { readonly written: false; readonly held: string | null }

/** The server's words, without the arguments an unknown-command error repeats, which hold the script and the row. */
function serverWords(error: unknown): string {
  return toErrorMessage(error).split(', with args beginning with')[0] as string
}

/**
 * Whether `error` is the server refusing `EVAL` itself: an ACL without `+eval` answers `NOPERM`, and a server without
 * the command, such as one that renamed it away, answers `ERR unknown command`.
 * NOTE: Valkey 9 answers `EVAL` on a key the user may not write the same way, `NOPERM No permissions to access a key`,
 * so that is taken for one too. The write without `eval` then meets the same refusal and throws with it, before any
 * warning, so it never makes a write the ACL forbids. A command inside the script that the ACL forbids, such as `HSET`
 * for a user with `-hset`, is not taken for one: Valkey 9 answers it with `ERR ACL failure in script`, and that rewrite
 * throws and is reported, as any other error of the script is.
 */
function isEvalRefused(error: unknown): boolean {
  const message = toErrorMessage(error)
  return message.startsWith('NOPERM') || /^ERR unknown command\b/i.test(message)
}

/** What Redis hashes for a key's slot: the text in its first `{...}` when that is not empty, else the whole key. */
function slotText(key: string): string {
  const open = key.indexOf('{')
  if (open === -1) return key
  const close = key.indexOf('}', open + 1)
  return close <= open + 1 ? key : key.slice(open + 1, close)
}

/** Whether two keys are in one Cluster slot for certain: they hash the same text. */
function sameSlot(a: string, b: string): boolean {
  return slotText(a) === slotText(b)
}

/** A script refused because its keys are in different slots, before it ran. */
function isCrossSlot(error: unknown): boolean {
  return toErrorMessage(error).startsWith('CROSSSLOT')
}

/** `[cursor, names]`, as ioredis answers `SCAN`. */
function isScanReply(reply: unknown): reply is [string, string[]] {
  return Array.isArray(reply) && typeof reply[0] === 'string' && isStringList(reply[1])
}

/** Factory around {@link IamRedisAdapter}, for callers who prefer functions to `new`. */
export function iamRedisAdapter(...args: ConstructorParameters<typeof IamRedisAdapter>): IamRedisAdapter {
  return new IamRedisAdapter(...args)
}
