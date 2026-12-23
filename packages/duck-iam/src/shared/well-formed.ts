import { throwIamValidationFailed } from '../core/errors'

/**
 * Half of a UTF-16 surrogate pair without the other half. Under the `u` flag a whole pair is one code point, so only a
 * lone half matches.
 * NOTE: a regex, not `String.prototype.isWellFormed`, which Node 18 lacks.
 */
export const LONE_SURROGATE = /[\uD800-\uDFFF]/u

/** Why such text is refused, worded to follow a sentence that names it. */
const KEPT_AS_UTF8 = 'a store keeps text as UTF-8, where half of a surrogate pair becomes U+FFFD'

/** Whether `text` holds no half of a surrogate pair without the other half. */
export function isWellFormedText(text: string): boolean {
  return !LONE_SURROGATE.test(text)
}

/** Every lone half, for {@link asKeptAsUtf8}. */
const LONE_SURROGATES = new RegExp(LONE_SURROGATE.source, 'gu')

/**
 * `text` as a store that keeps it as UTF-8 gives it back: each half of a surrogate pair without the other half becomes
 * U+FFFD, as `Buffer.from(text, 'utf8').toString('utf8')` does. Postgres, MySQL and SQLite keep a text column so, and
 * Redis a key, a hash field and a set member. A JSON value can keep the half, as a `\u` escape.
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
    return illFormedTextIn(fields.targets, 'targets') ?? illFormedTextInEach(fields.rules, 'rules', RULE_FIELDS)
  }
  return (
    illFormedTextIn(fields.scope, 'scope') ??
    illFormedTextIn(fields.inherits, 'inherits') ??
    illFormedTextInEach(fields.permissions, 'permissions', PERMISSION_FIELDS)
  )
}

const RULE_FIELDS = ['conditions'] as const
const PERMISSION_FIELDS = ['scope', 'conditions'] as const

/** {@link illFormedTextIn} over the `fields` of each item of `list`, when it is a list. */
function illFormedTextInEach(list: unknown, path: string, fields: readonly string[]): IIllFormedText | undefined {
  if (!Array.isArray(list)) return undefined
  for (let i = 0; i < list.length; i++) {
    const item: unknown = list[i]
    if (typeof item !== 'object' || item === null) continue
    for (const field of fields) {
      const found = illFormedTextIn((item as Record<string, unknown>)[field], `${path}[${i}].${field}`)
      if (found !== undefined) return found
    }
  }
  return undefined
}

function holdsIllFormedText(value: unknown): boolean {
  if (typeof value === 'string') return LONE_SURROGATE.test(value)
  if (typeof value !== 'object' || value === null) return false
  const seen = new Set<object>()
  const stack: unknown[] = [value]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node === 'string') {
      if (LONE_SURROGATE.test(node)) return true
      continue
    }
    if (typeof node !== 'object' || node === null || seen.has(node)) continue
    seen.add(node)
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) stack.push(node[i])
      continue
    }
    for (const key of Object.keys(node)) {
      if (LONE_SURROGATE.test(key)) return true
      stack.push((node as Record<string, unknown>)[key])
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
      if (LONE_SURROGATE.test(node)) return { key: false, path, text: node }
      continue
    }
    if (typeof node !== 'object' || node === null || seen.has(node)) continue
    seen.add(node)
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) stack.push([node[i], `${path}[${i}]`])
      continue
    }
    for (const key of Object.keys(node)) {
      if (LONE_SURROGATE.test(key)) return { key: true, path, text: key }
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
 * Throws `IAM_VALIDATION_FAILED` for an id or a scope that is not well-formed text. `undefined` is none, so it passes.
 * SECURITY: Postgres, MySQL, SQLite and Redis keep text as UTF-8, where `x\uD800`, `x\uDBFF` and `x\uFFFD` are one text.
 * One of them would read, or be granted under, what is kept for another.
 */
export function assertWellFormedId(name: keyof typeof KEPT_UNDER_ANOTHER, value: string | undefined): void {
  if (value === undefined || isWellFormedText(value)) return
  throwIamValidationFailed('request', [
    {
      code: 'INVALID_TYPE',
      message: `"${name}" must be well-formed text: ${KEPT_AS_UTF8}, so ${KEPT_UNDER_ANOTHER[name]}`,
      path: name,
      type: 'error',
    },
  ])
}

/** Where `found` is, for a message: never the key itself, since a message can go back to whoever sent the row. */
function whereOf(found: IIllFormedText, quote: string): string {
  const where = found.path === '' ? 'the row' : `${quote}${found.path}${quote}`
  return found.key ? `a key of ${where}` : where
}

/**
 * Throws `IAM_VALIDATION_FAILED` for a policy or role to be saved that holds text that is not well-formed, where a
 * store compares it ({@link illFormedComparedTextIn}).
 * SECURITY: the store would keep the row under another id, or keep an id the row names as other text than its grants
 * hold. The message names where the text is, never the text, since it goes back to whoever sent the row.
 */
export function assertWellFormedRow(kind: 'policy' | 'role', row: unknown): void {
  const found = illFormedComparedTextIn(kind, row)
  if (found === undefined) return
  throwIamValidationFailed(kind, [
    {
      code: 'INVALID_TYPE',
      message: `${whereOf(found, '"')} must be well-formed text: ${KEPT_AS_UTF8}`,
      path: found.path,
      type: 'error',
    },
  ])
}

/**
 * What is wrong with a stored policy or role that holds text that is not well-formed, where a store compares it, or
 * `undefined` when it holds none. Worded to follow the name of the row.
 */
export function illFormedComparedTextProblem(kind: 'policy' | 'role', row: unknown): string | undefined {
  const found = illFormedComparedTextIn(kind, row)
  if (found === undefined) return undefined
  const fix =
    found.path === 'id'
      ? 'Save the row again under a well-formed id, and delete this one'
      : 'Save the row again with well-formed text'
  return (
    `${whereOf(found, '`')} is ${JSON.stringify(found.text)}, which is not well-formed text: ${KEPT_AS_UTF8}, so it ` +
    `may not match what it names. ${fix}`
  )
}
