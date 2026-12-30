import { throwIamError, throwIamValidationFailed } from '../core/errors'

/**
 * The most UTF-8 bytes of a text key Postgres keeps in a btree index entry: 2,704 bytes a tuple, less its 8-byte header
 * and the 4-byte header of a long text value. Over it, Postgres refuses the write with a raw driver error.
 */
export const IAM_PG_MAX_KEY_BYTES = 2692

/**
 * The most UTF-8 bytes the three text columns of a grant's unique index entry on Postgres hold together: 2,704 bytes an
 * entry, less a 16-byte header with the null bitmap, and for each of the three columns up to 4 bytes of length and 3
 * of alignment before its bytes.
 */
export const IAM_PG_GRANT_KEY_BYTES = 2704 - 16 - 7 * 3

/**
 * Throws `IAM_ENGINE_PARAM_INVALID` (`too-long`, with the byte count as `length`, `name` `'subjectId, roleId, scope'`)
 * for a grant whose `(subject, role, scope)` index entry Postgres cannot hold, before any write.
 * SECURITY: each part passed its column's check, and Postgres refused the three together with a raw 54000 a caller
 * cannot tell from an outage. Postgres compresses a long entry first, so some longer keys of repeated text would fit;
 * they are refused too. A lone surrogate counts as the 3 bytes of U+FFFD that a driver sends for it.
 */
export function iamAssertPgGrantKeyFits(subjectId: string, roleId: string, scope: string | undefined): void {
  // A UTF-16 code unit is at most 3 bytes of UTF-8, so a shorter key cannot be over.
  if ((subjectId.length + roleId.length + (scope?.length ?? 0)) * 3 <= IAM_PG_GRANT_KEY_BYTES) return
  const length = utf8Bytes(subjectId) + utf8Bytes(roleId) + (scope === undefined ? 0 : utf8Bytes(scope))
  if (length > IAM_PG_GRANT_KEY_BYTES) {
    throwIamError('IAM_ENGINE_PARAM_INVALID', { length, name: 'subjectId, roleId, scope', reason: 'too-long' })
  }
}

/** The UTF-8 bytes of `text`, a lone surrogate as the 3 bytes of U+FFFD. */
function utf8Bytes(text: string): number {
  let bytes = 0
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i)
    if (unit < 0x80) bytes += 1
    else if (unit < 0x800) bytes += 2
    else if (unit >= 0xd800 && unit <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1)
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4
        i++
      } else bytes += 3
    } else bytes += 3
  }
  return bytes
}

/** The deepest JSON document MySQL keeps, counting each object, list and the value inside, as `JSON_DEPTH` does. */
export const IAM_MYSQL_MAX_JSON_DEPTH = 100

/**
 * Throws `IAM_ENGINE_PARAM_INVALID` (`too-long`, with the byte count as `length`) for a `value` over
 * {@link IAM_PG_MAX_KEY_BYTES} UTF-8 bytes, which a Postgres primary key or indexed column cannot hold.
 */
export function iamAssertPgKeyFits(name: string, value: string): void {
  // A UTF-16 code unit is at most 3 bytes of UTF-8, so a shorter value cannot be over.
  if (value.length * 3 <= IAM_PG_MAX_KEY_BYTES) return
  const length = new TextEncoder().encode(value).length
  if (length > IAM_PG_MAX_KEY_BYTES) throwIamError('IAM_ENGINE_PARAM_INVALID', { name, reason: 'too-long', length })
}

/**
 * Throws `IAM_VALIDATION_FAILED` (`LIMIT_EXCEEDED` at `name`) for a `value` nested deeper than
 * {@link IAM_MYSQL_MAX_JSON_DEPTH}, which a MySQL `JSON` column refuses at the write.
 * NOTE: walked with a stack, not recursion, so a deep value cannot overflow the call stack.
 */
export function iamAssertMysqlJsonDepth(kind: 'policy' | 'role', name: string, value: unknown): void {
  const stack: [unknown, number][] = [[value, 1]]
  for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
    const [item, depth] = next
    if (depth > IAM_MYSQL_MAX_JSON_DEPTH) {
      throwIamValidationFailed(kind, [
        {
          code: 'LIMIT_EXCEEDED',
          message: `"${name}" is nested deeper than the ${IAM_MYSQL_MAX_JSON_DEPTH} levels MySQL keeps in a JSON column`,
          path: name,
          type: 'error',
        },
      ])
    }
    if (typeof item !== 'object' || item === null) continue
    for (const child of Array.isArray(item) ? item : Object.values(item)) stack.push([child, depth + 1])
  }
}

/** The most significant digits of a number every SQL store's JSON keeps as it is, as MySQL's parser does. */
export const IAM_EXACT_JSON_DIGITS = 15

/** The largest power of ten a double holds exactly, so a parse of `d * 10^e` within it is one correctly rounded step. */
export const IAM_EXACT_JSON_EXPONENT = 22

/**
 * Whether a JSON parser reads `n` back as `n` where it is shown to: a whole number below 2^63, which MySQL and Prisma's
 * query engine keep as a 64-bit integer, or `d * 10^e` with `d` of at most {@link IAM_EXACT_JSON_DIGITS} digits and `e`
 * within {@link IAM_EXACT_JSON_EXPONENT} either way, where a double parse is exact. A whole number from 2^63 up to
 * 1e21, which JavaScript writes with no exponent, is refused.
 * SECURITY: fails closed. A number such as 1.5e-30 or 5e-324 may well be kept, but no run has shown it, so it is refused.
 * An earlier form of this check, never released, passed a whole number from 2^63 up to 1e21 whose digits end in zeros,
 * such as 1e20, as `d * 10^e`, though those stores keep it as no 64-bit integer; no run has shown them keep it either.
 */
export function iamKeepsJsonNumber(n: number): boolean {
  if (Number.isInteger(n)) {
    const size = Math.abs(n)
    if (size < 2 ** 63) return true
    if (size < 1e21) return false
  }
  const [mantissa = '', exponent = '0'] = String(Math.abs(n)).split('e')
  const [whole = '', fraction = ''] = mantissa.split('.')
  const digits = `${whole}${fraction}`.replace(/^0+/, '')
  const significand = digits.replace(/0+$/, '')
  const scale = Number(exponent) - fraction.length + (digits.length - significand.length)
  return (
    significand.length <= IAM_EXACT_JSON_DIGITS && scale >= -IAM_EXACT_JSON_EXPONENT && scale <= IAM_EXACT_JSON_EXPONENT
  )
}

/**
 * The path of the first number in `value` that {@link iamKeepsJsonNumber} says a store would keep as another, written
 * as the validator writes paths (`rules[0].conditions.all[0].value`), or `undefined` when there is none.
 */
export function iamInexactJsonNumberAt(value: unknown, path: string): string | undefined {
  const stack: [unknown, string][] = [[value, path]]
  for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
    const [item, at] = next
    if (typeof item === 'number') {
      if (!iamKeepsJsonNumber(item)) return at
      continue
    }
    if (typeof item !== 'object' || item === null) continue
    const children: [unknown, string][] = Array.isArray(item)
      ? item.map((child, i) => [child, `${at}[${i}]`])
      : Object.entries(item).map(([key, child]) => [child, at === '' ? key : `${at}.${key}`])
    // Reversed, so the first number in the value's own order is the one named.
    for (let i = children.length - 1; i >= 0; i--) stack.push(children[i] as [unknown, string])
  }
  return undefined
}

/**
 * Throws `IAM_VALIDATION_FAILED` (`INVALID_TYPE` at the number) for a number in the `fields` of `row` that `store`
 * would keep as another.
 * SECURITY: a deny compares against what was stored. MySQL kept a score of 0.9999999999999999 as 1, so a deny on
 * `score lt 1` let the subject through; Prisma's query engine kept `lt 0.1 + 0.2` as `lt 0.3`.
 */
export function iamAssertJsonNumbersKept(
  kind: 'policy' | 'role',
  row: object,
  fields: readonly string[],
  store: string,
): void {
  for (const field of fields) {
    const at = iamInexactJsonNumberAt(Reflect.get(row, field), field)
    if (at === undefined) continue
    throwIamValidationFailed(kind, [
      {
        code: 'INVALID_TYPE',
        message: `"${at}" has more than ${IAM_EXACT_JSON_DIGITS} significant digits, which ${store} keeps as another number`,
        path: at,
        type: 'error',
      },
    ])
  }
}

/**
 * Throws `IAM_ATTRIBUTES_INVALID` (`not-storable`, with the key) for a number in an attribute bag that `store` would
 * keep as another; see {@link iamAssertJsonNumbersKept}. A merge checks the bag it writes too, since a stored number
 * the store read back as another is written again; the key names the one to correct.
 */
export function iamAssertAttributeNumbersKept(adapter: string, subjectId: string, attrs: object): void {
  for (const [key, value] of Object.entries(attrs)) {
    if (iamInexactJsonNumberAt(value, key) !== undefined) {
      throwIamError('IAM_ATTRIBUTES_INVALID', { adapter, key, reason: 'not-storable', subjectId })
    }
  }
}
