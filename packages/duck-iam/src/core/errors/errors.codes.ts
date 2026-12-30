import { detail, fault } from '@gentleduck/error'

export { detail, fault }

/** Every code this package raises, at its HTTP status, carrying what the code itself cannot say.
 *  Phase 1 only: the ~150 ad-hoc adapter/server/client sites are not in this registry yet. */
export const IAM_ERRORS = {
  IAM_CONDITION_REGEX_INPUT_TOO_LARGE: detail<{ field: string; length: number }>(400),
  IAM_CONDITION_GROUP_INVALID: detail<{
    reason: 'depth' | 'unknown-keys' | 'several-keys' | 'leaf-and-group'
    detail: string
  }>(400),
  IAM_CONDITION_OPERAND_TYPE: detail<{ field: string; operator: string; detail: string }>(400),
  IAM_CONDITION_PATTERN_REFUSED: detail<{ field: string; reason: 'too-long' | 'uncompilable'; detail: string }>(400),
  IAM_CONDITION_USER_SOURCED_PATTERN: detail<{ field: string; value: string }>(400),
  IAM_CONDITION_OPERATOR_UNKNOWN: detail<{ operator: string; field?: string }>(400),
  IAM_CONDITION_ITEMS_NOT_ARRAY: detail<{ key: 'all' | 'any' | 'none' }>(400),
  IAM_POLICY_COMPILE_FAILED: detail<{ policyId: string; detail: string }>(500),
  IAM_TABLE_TOO_LARGE: detail<{ actions: number; resources: number; indexed: number; limit: number }>(500),
  IAM_VALIDATION_FAILED: detail<{ kind: 'policy' | 'role' | 'rule' | 'request'; issues: readonly string[] }>(400),
  IAM_SCOPE_INVALID: detail<{ adapter: string; reason: 'empty' | 'wildcard-on-grant' }>(400),
  IAM_ATTRIBUTES_INVALID: detail<{
    adapter: string
    subjectId: string
    reason: 'not-object' | 'not-plain' | 'forbidden-key' | 'not-storable' | 'not-finite'
    got?: string
    key?: string
  }>(400),
  IAM_UNREADABLE_POLICY: fault<{ adapter: string; policyId: string; detail: string }>(500),
  IAM_UNREADABLE_ROLE: fault<{ adapter: string; roleId: string; detail: string }>(500),
  IAM_ROLE_NOT_FOUND: fault<{ adapter: string }>(404),
  IAM_INHERITANCE_TOO_DEEP: detail<{ roleId: string; inherited: string; limit: number }>(500),
  IAM_ASSIGN_OPTIONS_UNSUPPORTED: detail<{ adapter: string; fields: readonly string[] }>(400),
  IAM_ASSIGN_WINDOW_EMPTY: detail<{ adapter: string }>(400),
  /**
   * A grant's `startsAt` or `expiresAt` is no valid `Date`, or one the store cannot keep as given: outside years 1 to
   * 9999, or, on Drizzle, between two instants a window column of your own keeps, such as a millisecond past a whole
   * second in a column that keeps whole seconds, which would move the bound. `unitMs` is given only then: the step the
   * column keeps, as `1000` for whole seconds. Round the bound to it, or give the column milliseconds.
   */
  IAM_ASSIGN_WINDOW_INVALID_DATE: detail<{ adapter: string; field: 'startsAt' | 'expiresAt'; unitMs?: number }>(400),
  /**
   * The subject holds the grant already, with another window or other attributes than the call asks for. Nothing of
   * the call is written: revoke the grant, then assign it again, in one `withTransaction` where the driver has one.
   * `index` is the row of a batch.
   */
  IAM_ASSIGN_GRANT_HELD: detail<{
    adapter: string
    fields: readonly ('startsAt' | 'expiresAt' | 'attributes')[]
    index?: number
  }>(409),
  /**
   * Inside a transaction of yours, another connection committed the grant the call asks for while the transaction ran,
   * so the write failed on the grant's unique key. The call wrote nothing, and the transaction cannot go on: Postgres
   * has ended it at the error, and MySQL reads only the transaction's snapshot, which lacks the other row. Run the
   * transaction again. The Prisma adapter throws it on the `tx` client a transaction of yours hands it, with Prisma's
   * `P2002` as `cause`.
   */
  IAM_ASSIGN_GRANT_RACED: detail<{ adapter: string }>(409),
  /**
   * A stored attribute bag does not read: the subject's own, or a scoped grant's. `index` is given for a grant's bag
   * the HTTP adapter's server sent, and names the grant's place in its answer.
   */
  IAM_ATTRIBUTES_CORRUPT: fault<{
    adapter: string
    subjectId: string
    reason: 'parse-failed' | 'not-object'
    index?: number
  }>(500),
  /**
   * The engine config cannot be used. `field` names the option, as `'hooks.onDeny'` for a hook, or `'config'` for a
   * config that is no object. For an option or a hook the engine does not read, `got` is `'unknown option'` or
   * `'unknown hook'`, and `nearest` the one it was most likely meant as: `'hooks'` for a hook given at the top level.
   * The constructors of the memory, file, HTTP, Redis and Drizzle adapters and of the Redis invalidator throw it too,
   * for an option they do not read or a value they cannot use, such as a Redis `keyPrefix` holding `assignments:`.
   */
  IAM_ENGINE_INVALID_CONFIG: detail<{
    field: string
    got: string | number
    allowed?: readonly string[]
    constraint?: string
    nearest?: string
  }>(500),
  IAM_ENGINE_POLICY_COMBINE_INCOMPATIBLE: detail<{ mode: string; policyCombine: string }>(500),
  IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED: 500,
  IAM_EVALUATE_RULE_PRIORITY_INVALID: detail<{ policyId?: string; priority?: unknown }>(500),
  IAM_EVALUATE_RULE_EFFECT_UNKNOWN: detail<{ policyId: string; ruleId: string; effect: unknown }>(500),
  IAM_EVALUATE_ALGORITHM_UNKNOWN: detail<{ policyId: string; algorithm: string }>(500),
  IAM_EVALUATE_POLICY_TARGETS_UNREADABLE: detail<{ policyId: string; detail: string }>(500),
  IAM_BUILDER_WHEN_EMPTY_LIST: detail<{ method: 'roles' | 'scopes' | 'resourceType' }>(500),
  IAM_BUILDER_WHEN_GROUP_CONFLICT: 500,
  IAM_BUILDER_WHEN_CALLBACK_INVALID: detail<{ reason: 'not-a-builder' | 'builder-in-use'; got: string }>(500),
  IAM_BUILDER_RULE_SCOPE_EMPTY: detail<{ ruleId: string }>(500),
  IAM_BUILDER_RULE_UNCONFIGURED: detail<{ ruleId: string }>(500),
  IAM_BUILDER_ARGUMENT_INVALID: detail<{ method: string; reason: 'not-text' | 'wildcard'; got: string }>(500),
  IAM_ENGINE_PARAM_INVALID: detail<{
    /**
     * The argument or field refused, as `'subjectId'`, `'rows[2]'` or `'roles[3].id'`. A grant whose three ids together
     * pass what one entry of a Postgres index holds names all three: `'subjectId, roleId, scope'`.
     */
    name: string
    reason: 'empty' | 'too-long' | 'collides'
    got?: string
    length?: number
    /**
     * For an import's `'collides'`, the other row the store keeps as one with `name`: its place in the snapshot, as
     * `policies[0].id`, or `'stored'` for a row stored under another spelling. Never the id itself.
     */
    with?: string
  }>(400),
  IAM_ENGINE_ATTRIBUTES_PARAM_INVALID: detail<{
    /** `'too-deep'` is no longer raised: a value nested past a flat record is `'not-storable'`. */
    reason: 'not-object' | 'not-plain' | 'forbidden-key' | 'not-storable' | 'not-finite' | 'too-many-keys' | 'too-deep'
    got?: string
    key?: string
    count?: number
    depth?: number
  }>(400),
  IAM_ENGINE_SNAPSHOT_VERSION_UNSUPPORTED: detail<{ got: string }>(400),
  IAM_ENGINE_SNAPSHOT_FIELD_INVALID: detail<{ field: 'policies' | 'roles' }>(400),
  /**
   * An import can put the policy at `place` in the snapshot's order only by steps a failure could stop at with access
   * wider than either side allows: a stored policy it must delete to move, or a save the safe order would put first.
   * Nothing is written. Run the import in `withTransaction`, whose rollback undoes a failed one, on a driver whose
   * transaction holds. Not on better-sqlite3 or `bun:sqlite`, Prisma's D1 adapter, or a drizzle sqlite-proxy that keeps
   * no connection per transaction: there a rollback undoes nothing. A failed move saves the stored policy back, and
   * leaves it missing only when that save fails too.
   */
  IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION: detail<{ policyId: string; place: string }>(409),
  IAM_ENGINE_PRELOAD_VALIDATION_FAILED: detail<{ count: number; problems: readonly string[] }>(500),
  IAM_ENGINE_ROW_CAP_EXCEEDED: detail<{ noun: string; count: number; cap: number; capField: string }>(500),
  IAM_ENGINE_SUBJECT_LOAD_SHED: detail<{ subjectId: string; inFlight: number; cap: number }>(503),
  IAM_ENGINE_INVALIDATOR_SHAPE_INVALID: 500,
  IAM_ENGINE_INTERPRETER_DISAGREEMENT: detail<{ compiled: boolean; interpreted: boolean; detail: string }>(500),
  IAM_ENGINE_EXPLAIN_UNAVAILABLE: 500,
  IAM_ENGINE_BATCH_TOO_LARGE: detail<{ count: number; limit: number }>(400),
  /**
   * `admin.assignRoles` or `admin.revokeRoles` refused, nothing written: the adapter has no one-statement form of the
   * batch, the call is outside `withTransaction`, and the batch gives `subjectId` more than one role. Written one row
   * after another, a check in between could see a grant without the ban beside it. Run the batch in
   * `withTransaction`, or make one call per role.
   */
  IAM_ENGINE_BATCH_NOT_ATOMIC: detail<{ subjectId: string; constraint: string }>(400),
  IAM_ENGINE_ADAPTER_NOT_TRANSACTIONAL: 500,
  /** A call failed with a value that throws when it is read. The check it belongs to is denied. */
  IAM_ENGINE_REJECTION_UNREADABLE: 500,
  /**
   * A scope move the engine does as a grant and a revoke, for an adapter with no `updateAssignmentScope`, did not
   * happen. `'time-boxed'`: refused, nothing written, as the subject holds a grant with a time window the engine cannot
   * read and would drop. `'window-unknown'`: refused, as the adapter has no `getSubjectGrantBoundary` and does not
   * declare `storesGrantWindows: false`. `'unscoped'`: refused, as the grant is unscoped, and a revoke with no scope
   * would take the role at every scope too. The engine writes every grant at its new scope first and takes every grant
   * from its old one second, so between the two a check at each scope sees what the subject held before and after
   * together. `'not-atomic'`: refused, nothing written, outside `withTransaction`, as the two scopes may be one row to
   * the store (they differ only in case, accents or trailing spaces), or a `moveRoleScopes` batch moves more than one
   * role of `subjectId`, which no store moves in one statement; run it in `withTransaction`, or make one call per role.
   * `'restored'`: the store refused a new
   * grant, and the ones written before it were taken back, so the subject holds what it held. `'unsettled'`: a write
   * failed in a way that may still land, a take-back failed, a grant at its old scope could not be taken, or one at its
   * new scope could not be written again after the store took the two scopes for one. The subject may hold the role at
   * both scopes, or at neither until a write lands. After such a failure nothing is written again, and `unsettled`
   * lists every move of the call not done; one read as held at neither scope, removed from the old one and missing at
   * the new one, has `heldAtNeither: true`, and its grant must be given again by hand. `'lost'` is no longer thrown.
   * The Redis adapter moves a grant itself, in one Lua script. `'no-eval'`: refused, nothing written, as the client has
   * no `eval` or the server refuses it. Give the client `eval` and its Redis user `+eval`. Failing that, revoke the grant
   * with its scope named, never with none, which takes the role at every scope, then grant it at the new one; the moved
   * grant then comes last in `scopedRoles`. `'unread'`: the script's reply could not be read; the subject holds the old
   * grant or the new one. The HTTP adapter moves one in a `PATCH` and throws `'unread'` for an answer with no boolean
   * `moved`.
   */
  IAM_ENGINE_SCOPE_MOVE_FAILED: detail<{
    reason:
      | 'time-boxed'
      | 'window-unknown'
      | 'unscoped'
      | 'not-atomic'
      | 'restored'
      | 'lost'
      | 'unsettled'
      | 'no-eval'
      | 'unread'
    subjectId?: string
    constraint?: string
    unsettled?: readonly {
      subjectId: string
      roleId: string
      fromScope: string
      toScope?: string
      heldAtNeither?: true
    }[]
  }>(500),
  IAM_CACHE_CONFIG_INVALID: detail<{ field: 'maxSize' | 'ttlMs'; got: number; constraint: string }>(500),
  IAM_DT_FLOW_BUFFER_SIZE_INVALID: detail<{ got: number }>(500),
  IAM_METRICS_SAMPLE_SIZE_INVALID: detail<{ got: number }>(500),
  IAM_REDIS_ASSIGNMENT_ENCODING_INVALID: detail<{ field: 'role' | 'scope' }>(500),
  /**
   * The Redis invalidator's `tenantId` is no slug of 1 to 64 letters, digits, `_` or `-`. `got` is the text given, or,
   * for a `tenantId` that is not text, its type, such as `'null'` or `'a number'`.
   */
  IAM_REDIS_INVALIDATOR_TENANT_ID_INVALID: detail<{ got: string }>(500),
  IAM_REDIS_INVALIDATOR_SECRET_EMPTY: 500,
  IAM_REDIS_INVALIDATOR_CANONICAL_DEPTH_EXCEEDED: detail<{ depth: number }>(500),
  IAM_CLIENT_PERMISSIONS_FETCH_FAILED: detail<{ status: number }>(502),
  IAM_CLIENT_PROVIDER_MISSING: detail<{ framework: 'react' | 'vue'; detail: string }>(500),
  IAM_CLIENT_VUE_COMPUTED_MISSING: detail<{ detail: string }>(500),
  IAM_FILE_PATH_INVALID: detail<{
    reason:
      | 'dotdot-segment'
      | 'not-resolvable-absolute'
      | 'not-absolute'
      | 'rootdir-not-absolute'
      | 'escapes-rootdir'
      | 'symlink-escapes-rootdir'
      | 'dangling-symlink'
    path?: string
    rootDir?: string
  }>(500),
  IAM_FILE_STORE_FIELD_INVALID: detail<{
    field: 'policies' | 'roles' | 'assignments' | 'attributes' | 'policyOrder'
    got: string
  }>(500),
  IAM_FILE_READ_FAILED: fault<{ code: string; detail: string }>(500),
  IAM_FILE_STORE_CORRUPT: detail<{ path: string; reason: 'parse-failed' | 'not-object'; got?: string }>(500),
  IAM_FILE_STATE_DISCARDED: 500,
  IAM_FILE_STORE_CHANGED: detail<{ path: string; attempts: number }>(409),
  IAM_FILE_MKDIR_FAILED: detail<{ path: string; code: string }>(500),
  IAM_FILE_ASSIGNMENTS_CORRUPT: detail<{ subjectId: string }>(500),
  IAM_HTTP_ID_INVALID: detail<{
    field: string
    reason: 'empty' | 'separator' | 'dot-segment' | 'too-long' | 'not-well-formed' | 'url-too-long'
    value?: string
    length?: number
    limit?: number
  }>(400),
  IAM_HTTP_OPTION_INVALID: detail<{ field: string; got: string; constraint: string }>(500),
  IAM_HTTP_BASE_URL_INVALID: detail<{
    reason: 'unparseable' | 'bad-scheme' | 'has-query-or-fragment' | 'host-not-allowed' | 'private-host'
    baseUrl?: string
    scheme?: string
    host?: string
  }>(500),
  IAM_HTTP_RESPONSE_ERROR: detail<{ status: number; body: string }>(502),
  /**
   * The HTTP adapter's server answered with a redirect, which the adapter neither follows nor sends again: a 3xx, or
   * the status 0 of an `opaqueredirect`. Point `baseUrl` at the final location.
   */
  IAM_HTTP_REDIRECT_REFUSED: detail<{ status: number }>(502),
  IAM_HTTP_CIRCUIT_OPEN: detail<{ state: 'open' | 'half-open-busy' }>(503),
  IAM_HTTP_RETRY_EXHAUSTED: detail<{ path: string }>(500),
  IAM_HTTP_LIST_INVALID: detail<{ path: string; got: string }>(502),
  IAM_HTTP_RESPONSE_TOO_LARGE: detail<{ capBytes: number }>(500),
  IAM_HTTP_SUBJECT_ROLES_INVALID: detail<{
    subjectId: string
    reason: 'not-array' | 'entry-invalid'
    index?: number
    got?: string
  }>(502),
  /**
   * The HTTP adapter's server answered a subject's scoped grants in a form it cannot read. `index` names the grant.
   * `'entry-window-invalid'`: its `startsAt` or `expiresAt`, named by `field`, is neither `null` nor RFC 3339 text
   * with a zone, such as `2027-01-05T00:00:00.000Z`; `got` is the value's type, never its text.
   * `'entry-window-undeclared'`: it has such a bound while the adapter was told `storesGrantWindows: false`.
   */
  IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID: detail<{
    subjectId: string
    reason:
      | 'not-array'
      | 'entry-not-object'
      | 'entry-fields-invalid'
      | 'entry-window-invalid'
      | 'entry-window-undeclared'
    index?: number
    got?: string
    role?: string
    scope?: string
    field?: 'startsAt' | 'expiresAt'
  }>(502),
  /**
   * A grant's `startsAt` or `expiresAt` the Drizzle adapter cannot read as one instant, on any dialect. On Postgres the
   * schema reads a `timestamptz` only as the text DateStyle `ISO` prints, with a numeric offset, so text in another
   * style is refused: `SQL`, whose day and month swap places between DMY and MDY, or one that names the zone, such as
   * `CST`, which is China's and US Central's. Set the session's DateStyle to `ISO`. Elsewhere it is a bound that reads
   * as no date, such as
   * a hand-written `'infinity'` or INT64 max in a SQLite `integer` column, a zone-less text a `datetime` column of your
   * own cannot place, or a MySQL zero date. The read fails, so the check is denied. `got` is the text, cut at 64
   * characters, or the value's type.
   */
  IAM_DRIZZLE_TIMESTAMP_UNREADABLE: detail<{ got: string }>(500),
  /**
   * A MySQL connection whose client, connection or results character set is not utf8mb4, as mysql2's `charset` option
   * or a `SET NAMES` makes it. Text in another set lands under another id, and JSON reads back damaged. The call fails,
   * so the check is denied.
   */
  IAM_DRIZZLE_CHARSET_UNSUPPORTED: detail<{ client: string; connection: string; results: string }>(500),
  IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED: detail<{ framework: 'next' | 'express' | 'hono' | 'nest'; fn: string }>(500),
  IAM_SERVER_GET_USER_ID_REQUIRED: detail<{ framework: 'next' }>(500),
  /**
   * A server integration was set up with an option it cannot use: not an engine, an option key it does not know, a
   * `csrfCheck` that is neither a function nor `false`, or a Next rule in a form it does not match. Thrown at setup, so
   * the app fails to start rather than serve routes unchecked. `option` names the option, `reason` what is wrong.
   */
  IAM_SERVER_OPTION_INVALID: detail<{
    framework: 'next' | 'express' | 'hono' | 'nest' | 'generic'
    fn: string
    option: string
    reason: string
    /** What was given, and what form is expected. */
    detail: string
  }>(500),
} as const satisfies Record<string, number>
