import { throwIamValidationFailed } from '../core/errors'

/**
 * Half of a UTF-16 surrogate pair without the other half. Under the `u` flag a whole pair is one code point, so only a
 * lone half matches.
 */
export const LONE_SURROGATE = /[\uD800-\uDFFF]/u

/** Why such text is refused, worded to follow a sentence that names it. */
const KEPT_AS_UTF8 = 'a store keeps text as UTF-8, where half of a surrogate pair becomes U+FFFD'

/** `String.prototype.isWellFormed`, which Node has from 20. The lib this package builds with does not declare it. */
const nativeIsWellFormed = (String.prototype as { isWellFormed?: (this: string) => boolean }).isWellFormed

/**
 * Whether `text` holds no half of a surrogate pair without the other half.
 * PERF: every check asks it of its text. `isWellFormed` allocates nothing and answers text that has no character
 * past U+00FF without reading it. Node 18 lacks it, so there the regex reads the text.
 */
export const isWellFormedText: (text: string) => boolean =
  nativeIsWellFormed === undefined ? (text) => !LONE_SURROGATE.test(text) : (text) => nativeIsWellFormed.call(text)

/** Why the `field` of a request is refused. Built only for a refusal, so a check that passes allocates nothing. */
export function illFormedRequestText(field: string): string {
  return `\`${field}\` is not well-formed text: ${KEPT_AS_UTF8}, so it may not match what a store keeps for it`
}

/** Why text that holds U+0000, or starts with U+FEFF or U+FFFE, is refused, worded to follow a sentence that names it. */
const CUT_BY_A_DRIVER =
  "Node's node:sqlite reads a text only up to U+0000, which Postgres refuses, and bun:sqlite drops a U+FEFF or U+FFFE " +
  'at its start'

/**
 * Whether `text` is an id or a scope every store keeps, and every driver hands back, as it is: well-formed text with no
 * U+0000 in it, that does not start with U+FEFF or U+FFFE.
 * SECURITY: a driver that keeps one text as another lets one id read, or be granted, what is kept for another. Node's
 * node:sqlite binds a text whole and reads it back only up to U+0000, so a grant at `acme\u0000x` reads back as one at
 * `acme`. bun:sqlite drops a U+FEFF or U+FFFE at the start of a text it binds, U+FFFE swapping the bytes of the rest,
 * so a check for `\uFEFFbob` reads the grants of `bob`. No real id or scope holds any of them.
 * NOTE: asked of what a caller hands over, never of a stored row. The walks over stored policies and roles ask
 * {@link isWellFormedText}, so a row 6.0.0 stored with such text stays readable, and a grant stays revocable.
 * PERF: a check asks it of its scope and resource id: about 16 ns on Node and 11 ns on Bun for a 36-character id,
 * against 8 and 4 for {@link isWellFormedText} alone. A U+FEFF or U+FFFE past the start is kept by every driver, so
 * only the first character is read for them. Looking for them anywhere took 29 and 14 ns.
 */
export function isKeepableText(text: string): boolean {
  if (!isWellFormedText(text) || text.includes('\u0000')) return false
  const first = text.charCodeAt(0)
  return first !== 0xfeff && first !== 0xfffe
}

/**
 * Why the `field` of a request, holding `text`, is refused. For text {@link isKeepableText} refuses, and built only
 * then.
 */
export function unkeptRequestText(field: string, text: string): string {
  if (!isWellFormedText(text)) return illFormedRequestText(field)
  return `\`${field}\` must not hold U+0000 or start with U+FEFF or U+FFFE: ${CUT_BY_A_DRIVER}, so it may not match what a store keeps for it`
}

/** Every lone half, for {@link asKeptAsUtf8}. */
const LONE_SURROGATES = new RegExp(LONE_SURROGATE.source, 'gu')

/**
 * `text` as a store that keeps it as UTF-8 gives it back: each half of a surrogate pair without the other half becomes
 * U+FFFD, as `Buffer.from(text, 'utf8').toString('utf8')` does. Postgres, MySQL and SQLite keep a text column so, and
 * Redis a key, a hash field and a set member. A JSON value can keep the half, as a `\u` escape. `bun:sqlite` writes the
 * half as its three WTF-8 bytes instead, read back as three U+FFFD; the Drizzle adapter's `wtf8.ts` reaches those.
 */
export function asKeptAsUtf8(text: string): string {
  return text.replace(LONE_SURROGATES, '\uFFFD')
}

/** Text in a row that is not well-formed, and where it is. */
export interface IIllFormedText {
  /** Where it is, such as `targets.roles[0]`. For a key, the object that holds it, so the path never quotes it. */
  readonly path: string
  readonly text: string
  /** Whether `text` is a key of the object at `path`, not a value there. */
  readonly key: boolean
}

/**
 * The first text in `value`, a key or a string, that is not well-formed, or `undefined` when all of it is. `path` is
 * where `value` is, and starts each path found.
 * PERF: one walk that only tests, and only when it finds something a second that builds paths.
 * NOTE: a stack, not recursion, so a deep row cannot overflow it; each object is entered once, so a cycle ends.
 */
export function illFormedTextIn(value: unknown, path = ''): IIllFormedText | undefined {
  return holdsIllFormedText(value) ? locate(value, path) : undefined
}

/**
 * The first text in a policy or role that is not well-formed, among the text a store compares with its keys, fields or
 * members, or `undefined` when all of it is.
 * SECURITY: these name a row, a role or a scope that a store keeps as UTF-8, or are compared with one: the id, a
 * policy's `targets` and the `conditions` of its rules, and a role's `scope`, `inherits`, and the `scope` and
 * `conditions` of its permissions. Names, descriptions, metadata, rule ids, and the actions and resources of rules and
 * permissions are compared with nothing a store keeps, so they are left alone, and a 6.0.0 row with such text in them
 * stays readable.
 */
export function illFormedComparedTextIn(kind: 'policy' | 'role', row: unknown): IIllFormedText | undefined {
  if (typeof row !== 'object' || row === null) return undefined
  const fields = row as Record<string, unknown>
  const found = illFormedTextIn(fields.id, 'id')
  if (found !== undefined) return found
  if (kind === 'policy') {
    return illFormedTextIn(fields.targets, 'targets') ?? illFormedTextInItems(fields.rules, 'rules', false)
  }
  return (
    illFormedTextIn(fields.scope, 'scope') ??
    illFormedTextIn(fields.inherits, 'inherits') ??
    illFormedTextInItems(fields.permissions, 'permissions', true)
  )
}

/**
 * {@link illFormedTextIn} over the `scope`, when `scoped`, and then the `conditions` of each item of `list`, when it is
 * a list: the permissions of a role, or the rules of a policy.
 * PERF: building the table reads every role this way. Each field is read by name, once, so what is tested is what is
 * located, and its path is built only once it holds such text.
 */
function illFormedTextInItems(list: unknown, path: string, scoped: boolean): IIllFormedText | undefined {
  if (!Array.isArray(list)) return undefined
  for (let i = 0; i < list.length; i++) {
    const item: unknown = list[i]
    if (typeof item !== 'object' || item === null) continue
    if (scoped) {
      const scope = (item as { scope?: unknown }).scope
      if (holdsIllFormedText(scope)) return locate(scope, `${path}[${i}].scope`)
    }
    const conditions = (item as { conditions?: unknown }).conditions
    if (holdsIllFormedText(conditions)) return locate(conditions, `${path}[${i}].conditions`)
  }
  return undefined
}

function holdsIllFormedText(value: unknown): boolean {
  if (typeof value === 'string') return !isWellFormedText(value)
  if (typeof value !== 'object' || value === null) return false
  if (Array.isArray(value)) {
    const inList = illFormedInFlatList(value)
    if (inList !== undefined) return inList
  }
  const seen = new Set<object>()
  const stack: unknown[] = [value]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node === 'string') {
      if (!isWellFormedText(node)) return true
      continue
    }
    if (typeof node !== 'object' || node === null || seen.has(node)) continue
    seen.add(node)
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) stack.push(node[i])
      continue
    }
    for (const key of Object.keys(node)) {
      if (!isWellFormedText(key)) return true
      stack.push((node as Record<string, unknown>)[key])
    }
  }
  return false
}

/**
 * Whether a list that holds no list or object holds such text, or `undefined` for one that does, which the walk then
 * reads from its start.
 * PERF: a list of text, such as `inherits`, is read without the walk's set and stack, which building the table would
 * otherwise make for every role.
 */
function illFormedInFlatList(list: readonly unknown[]): boolean | undefined {
  for (let i = 0; i < list.length; i++) {
    const item: unknown = list[i]
    if (typeof item === 'string') {
      if (!isWellFormedText(item)) return true
    } else if (typeof item === 'object' && item !== null) {
      return undefined
    }
  }
  return false
}

function locate(value: unknown, start: string): IIllFormedText | undefined {
  const seen = new Set<object>()
  const stack: [unknown, string][] = [[value, start]]
  while (stack.length > 0) {
    const [node, path] = stack.pop() as [unknown, string]
    if (typeof node === 'string') {
      if (!isWellFormedText(node)) return { key: false, path, text: node }
      continue
    }
    if (typeof node !== 'object' || node === null || seen.has(node)) continue
    seen.add(node)
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) stack.push([node[i], `${path}[${i}]`])
      continue
    }
    for (const key of Object.keys(node)) {
      if (!isWellFormedText(key)) return { key: true, path, text: key }
      stack.push([(node as Record<string, unknown>)[key], path === '' ? key : `${path}.${key}`])
    }
  }
  return undefined
}

/** The consequence of each id or scope a caller hands over, worded to follow "so". */
const KEPT_UNDER_ANOTHER = {
  roleId: 'the grant would name another role',
  scope: 'the grant would name another scope',
  subjectId: 'it would read the grants and attributes of another subject',
  toScope: 'the grant would name another scope',
} as const

/**
 * Throws `IAM_VALIDATION_FAILED` for an id or a scope that {@link isKeepableText} refuses. `undefined` is none, so it
 * passes. For a grant, the target of a move, `setAttributes`, `getAttributes`, and the load of a subject for a check.
 * SECURITY: Postgres, MySQL, SQLite and Redis keep text as UTF-8, where `x\uD800`, `x\uDBFF` and `x\uFFFD` are one text,
 * and node:sqlite and bun:sqlite each hand back another text for one with U+0000 or a leading U+FEFF or U+FFFE. One of them would
 * read, or be granted under, what is kept for another.
 * NOTE: a revoke, a delete and the scope a move starts from are lookups and skip it, so what 6.0.0 stored can go.
 */
export function assertWellFormedId(name: keyof typeof KEPT_UNDER_ANOTHER, value: string | undefined): void {
  if (value === undefined || isKeepableText(value)) return
  const why = isWellFormedText(value)
    ? `must not hold U+0000 or start with U+FEFF or U+FFFE: ${CUT_BY_A_DRIVER}`
    : `must be well-formed text: ${KEPT_AS_UTF8}`
  throwIamValidationFailed('request', [
    { code: 'INVALID_TYPE', message: `"${name}" ${why}, so ${KEPT_UNDER_ANOTHER[name]}`, path: name, type: 'error' },
  ])
}

/** A grant a store answered for a subject, as {@link illFormedGrantProblem} reads it. */
interface IHeldGrant {
  readonly role?: unknown
  readonly scope?: unknown
}

/**
 * What is wrong with the grants a store answered for a subject, when one holds text that is not well-formed, or
 * `undefined` when none does. Worded to stand alone. What is no text is left to the checks that refuse it.
 * SECURITY: the memory, file and HTTP stores keep such text as it is, and 6.0.0 granted it. No request can name such a
 * scope, but a check with a hook and explain() refused the subject while checks without one allowed what its other roles
 * grant. The subject is refused, not the grant dropped: a condition can read a grant by its place, as
 * `subject.scopedRoles.0.role`, and a role id can still match `$subject.roles`.
 * PERF: asked once per load, and the subject cache keeps the answer.
 */
export function illFormedGrantProblem(roles: unknown, scopedRoles: unknown): string | undefined {
  const found = illFormedGrantIn(roles, false) ?? illFormedGrantIn(scopedRoles, true)
  if (found === undefined) return undefined
  const scope = typeof found.scope === 'string' ? ` in the scope ${JSON.stringify(found.scope)}` : ''
  return (
    `the grant of ${JSON.stringify(found.role)}${scope} holds text that is not well-formed: ${KEPT_AS_UTF8}, so no ` +
    `request can name it. ${REGRANT_FIRST}`
  )
}

/**
 * What the refusal of a grant asks for. The grant again with well-formed text comes first: a ban role taken away
 * before its holder had the new one is lifted, and nothing records who held it.
 */
const REGRANT_FIRST =
  'Grant it again with well-formed text first, under a role saved with a well-formed id if the role id is what is ' +
  'wrong, then revoke this one by its exact text'

function illFormedGrantIn(list: unknown, scoped: boolean): IHeldGrant | undefined {
  if (!Array.isArray(list)) return undefined
  for (const item of list as unknown[]) {
    const grant: IHeldGrant = scoped ? ((item ?? {}) as IHeldGrant) : { role: item }
    const { role, scope } = grant
    if (
      (typeof role === 'string' && !isWellFormedText(role)) ||
      (typeof scope === 'string' && !isWellFormedText(scope))
    ) {
      return grant
    }
  }
  return undefined
}

/** Where `found` is, for a message: never the key itself, since a message can go back to whoever sent the row. */
function whereOf(found: IIllFormedText, quote: string): string {
  const where = found.path === '' ? 'the row' : `${quote}${found.path}${quote}`
  return found.key ? `a key of ${where}` : where
}

/**
 * What is wrong with a stored policy or role that holds text that is not well-formed, where a store compares it, or
 * `undefined` when it holds none. Worded to follow the name of the row.
 * SECURITY: a role is deleted with its grants. Saved under a new id and deleted before its holders had the new one, a
 * ban role was lifted for good, and nothing recorded who held it, so the order is part of the fix.
 */
export function illFormedComparedTextProblem(kind: 'policy' | 'role', row: unknown): string | undefined {
  const found = illFormedComparedTextIn(kind, row)
  if (found === undefined) return undefined
  const fix =
    found.path !== 'id'
      ? 'Save the row again with well-formed text'
      : kind === 'role'
        ? 'Save the role again under a well-formed id, grant that id to every holder of this one and point the ' +
          'policies at it, and only then delete this one, since deleting it takes its grants'
        : 'Save the row again under a well-formed id, and delete this one'
  return (
    `${whereOf(found, '`')} is ${JSON.stringify(found.text)}, which is not well-formed text: ${KEPT_AS_UTF8}, so it ` +
    `may not match what it names. ${fix}`
  )
}
