import { throwIamError, throwIamValidationFailed } from '../core/errors'

/**
 * The most UTF-8 bytes of a text key Postgres keeps in a btree index entry: 2,704 bytes a tuple, less its 8-byte header
 * and the 4-byte header of a long text value. Over it, Postgres refuses the write with a raw driver error.
 */
export const IAM_PG_MAX_KEY_BYTES = 2692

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

/**
 * Whether a JSON parser that is exact to {@link IAM_EXACT_JSON_DIGITS} significant digits reads `n` back as `n`: a whole
 * number below 2^63, which MySQL and Prisma's query engine keep as a 64-bit integer, or one whose shortest decimal
 * form has no more digits.
 */
export function iamKeepsJsonNumber(n: number): boolean {
  if (Number.isInteger(n) && Math.abs(n) < 2 ** 63) return true
  const mantissa = String(Math.abs(n)).split('e')[0] ?? ''
  const digits = mantissa.replace('.', '').replace(/^0+/, '').replace(/0+$/, '')
  return digits.length <= IAM_EXACT_JSON_DIGITS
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
 * keep as another; see {@link iamAssertJsonNumbersKept}.
 */
export function iamAssertAttributeNumbersKept(adapter: string, subjectId: string, attrs: object): void {
  for (const [key, value] of Object.entries(attrs)) {
    if (iamInexactJsonNumberAt(value, key) !== undefined) {
      throwIamError('IAM_ATTRIBUTES_INVALID', { adapter, key, reason: 'not-storable', subjectId })
    }
  }
}
