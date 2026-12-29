import { throwIamValidationFailed } from '../core/errors'
import { isWellFormedText } from './well-formed'

/**
 * Whether no store keeps `text` as it is. Half of a surrogate pair on its own becomes U+FFFD in a text column and in
 * Redis, and Postgres `jsonb` and MySQL `JSON` refuse it. Postgres refuses U+0000 in text and in `jsonb`.
 */
function isUnkeepable(text: string): boolean {
  return text.includes('\u0000') || !isWellFormedText(text)
}

/**
 * A name or a scope the SQL schemas refuse as blank. Their checks read white space as Postgres `[[:space:]]` and
 * MySQL's ICU `[[:space:]]` do, which between them take JavaScript's `\s` and U+0085.
 */
const BLANK = /^[\s\u0085]*$/u

/** The largest `version` a Postgres or MySQL `integer` column keeps. */
const MAX_VERSION = 2_147_483_647

/**
 * The most levels of objects and lists a row may nest, the row itself the first: MySQL refuses JSON nested deeper than
 * 100. A policy's deepest condition the evaluator reads sits about 25 levels down.
 * SECURITY: the bound is this package's, the same on every runtime. Left to the runtime's copy and JSON, which go about
 * 40,000 levels deep on Bun, a role with metadata nested 30,000 deep was saved, and the file store's indented JSON grew
 * to 1.8 GB. Indented JSON costs about the square of the depth, so the bound is kept low.
 */
export const MAX_STORABLE_DEPTH = 100

/** Keys whose value is free-form: a row nested too deep is named at the first of them, as the copy names it. */
const FREE_FORM_KEYS: ReadonlySet<string> = new Set(['metadata', 'value'])

/** What a store cannot keep, and where it is. For a key, `path` is the object that holds it. */
interface IUnkeepable {
  readonly path: string
  readonly key: boolean
  readonly what: 'half of a surrogate pair' | 'U+0000' | 'a number JSON has not' | 'nested too deep'
}

/**
 * Throws `IAM_VALIDATION_FAILED` for a policy or role that a store would refuse, or keep as other values. Asked on a
 * write and never on a read, so a row 6.0.0 stored that way is still read.
 * SECURITY: `import` writes row by row. A row the store refused stopped it there, with the allows before it written and
 * the denies after it not, and a store that keeps another value, such as `null` for `Infinity` in a condition, can make
 * a deny that applied one that never does.
 * NOTE: it does not know the column sizes of a schema. MySQL refuses an id or a name over 191 characters and a
 * description over 1,024. It refuses a row nested deeper than {@link MAX_STORABLE_DEPTH} levels, as MySQL does.
 */
export function assertStorableRow(kind: 'policy' | 'role', row: unknown): void {
  if (typeof row !== 'object' || row === null) return
  const problem = fieldProblem(kind, row as Record<string, unknown>) ?? textProblem(row)
  if (problem === undefined) return
  throwIamValidationFailed(kind, [{ type: 'error', ...problem }])
}

type IProblem = {
  readonly code: 'INVALID_TYPE' | 'LIMIT_EXCEEDED' | 'MISSING_FIELD'
  readonly message: string
  readonly path: string
}

/** The fields a SQL schema keeps in a column of their own, with a type or a check of its own. */
function fieldProblem(kind: 'policy' | 'role', row: Record<string, unknown>): IProblem | undefined {
  if (kind === 'policy' && row.version !== undefined) {
    const { version } = row
    if (typeof version !== 'number' || !Number.isInteger(version) || version < 1 || version > MAX_VERSION) {
      return {
        code: 'INVALID_TYPE',
        message: `"version" must be a whole number from 1 to ${MAX_VERSION}, which the SQL stores keep in an integer column`,
        path: 'version',
      }
    }
  }
  if (typeof row.name !== 'string' || BLANK.test(row.name)) {
    return {
      code: 'MISSING_FIELD',
      message: '"name" must be text with a character other than white space, which the SQL stores refuse',
      path: 'name',
    }
  }
  // A text column on every SQL store: Postgres and Prisma refuse anything else at the write, which stopped an import.
  if (row.description !== undefined && row.description !== null && typeof row.description !== 'string') {
    return {
      code: 'INVALID_TYPE',
      message: '"description" must be text if given, which the SQL stores keep',
      path: 'description',
    }
  }
  if (kind === 'role' && typeof row.scope === 'string' && BLANK.test(row.scope)) {
    return {
      code: 'INVALID_TYPE',
      message: '"scope" must hold a character other than white space, which the SQL stores refuse',
      path: 'scope',
    }
  }
  return droppedMarkProblem(row.id, 'id') ?? (kind === 'role' ? droppedMarkProblem(row.scope, 'scope') : undefined)
}

/**
 * A U+FEFF or U+FFFE at the start of an id or a role's scope, which a SQL store keeps in a column of its own.
 * SECURITY: bun:sqlite drops one there when it binds the text, so `\uFEFFp` is saved over the policy `p`, a deny among
 * them. The engine refuses the same in a grant.
 */
function droppedMarkProblem(text: unknown, path: 'id' | 'scope'): IProblem | undefined {
  if (typeof text !== 'string' || (!text.startsWith('\uFEFF') && !text.startsWith('\uFFFE'))) return undefined
  return {
    code: 'INVALID_TYPE',
    message: `"${path}" must not start with U+FEFF or U+FFFE: bun:sqlite drops one there, so the row would be kept as another`,
    path,
  }
}

/** The first text, key or number anywhere in `row` that a store cannot keep. */
function textProblem(row: object): IProblem | undefined {
  const found = firstUnkeepable(row)
  if (found === undefined) return undefined
  const where = found.path === '' ? 'the row' : `"${found.path}"`
  if (found.what === 'nested too deep') {
    // Begun as the copy words its own refusal, so a row nested past the copy reads the same on every runtime.
    return {
      code: 'LIMIT_EXCEEDED',
      message: `is nested too deep to store, past ${MAX_STORABLE_DEPTH} levels, which MySQL refuses too; keep free-form data such as metadata a few levels deep`,
      path: found.path,
    }
  }
  const named = found.key ? `a key of ${where}` : where
  const why =
    found.what === 'half of a surrogate pair'
      ? 'must be well-formed text: a store keeps text as UTF-8, where half of a surrogate pair becomes U+FFFD or is refused'
      : found.what === 'U+0000'
        ? 'must not hold U+0000, which Postgres refuses in text and in JSON'
        : 'must be a finite number: a store keeps a row as JSON, where NaN and Infinity become null'
  // The message names where it is, never the text, since it goes back to whoever sent the row.
  return { code: 'INVALID_TYPE', message: `${named} ${why}`, path: found.path }
}

/**
 * A walk over every value and key of `value`.
 * NOTE: a stack, not recursion, so a deep row cannot overflow it; each object is entered once, so a cycle ends. It stops
 * at the first object past {@link MAX_STORABLE_DEPTH} levels, and names it at the first free-form key above it.
 */
function firstUnkeepable(value: object): IUnkeepable | undefined {
  const seen = new Set<object>()
  // Each entry: the value, its path, its level, and the path of the free-form key it is under, if any.
  const stack: [unknown, string, number, string | undefined][] = [[value, '', 1, undefined]]
  while (stack.length > 0) {
    const [node, path, depth, freeForm] = stack.pop() as [unknown, string, number, string | undefined]
    if (typeof node === 'string') {
      if (isUnkeepable(node)) return { key: false, path, what: whatIn(node) }
      continue
    }
    if (typeof node === 'number') {
      if (!Number.isFinite(node)) return { key: false, path, what: 'a number JSON has not' }
      continue
    }
    if (typeof node !== 'object' || node === null || seen.has(node)) continue
    if (depth > MAX_STORABLE_DEPTH) return { key: false, path: freeForm ?? path, what: 'nested too deep' }
    seen.add(node)
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i--) stack.push([node[i], `${path}[${i}]`, depth + 1, freeForm])
      continue
    }
    const keys = Object.keys(node)
    for (const key of keys) if (isUnkeepable(key)) return { key: true, path, what: whatIn(key) }
    for (let i = keys.length - 1; i >= 0; i--) {
      const key = keys[i] as string
      const at = path === '' ? key : `${path}.${key}`
      stack.push([
        (node as Record<string, unknown>)[key],
        at,
        depth + 1,
        freeForm ?? (FREE_FORM_KEYS.has(key) ? at : undefined),
      ])
    }
  }
  return undefined
}

function whatIn(text: string): IUnkeepable['what'] {
  return isWellFormedText(text) ? 'U+0000' : 'half of a surrogate pair'
}
