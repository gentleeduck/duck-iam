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
