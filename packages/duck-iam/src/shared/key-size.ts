import { throwIamError } from '../core/errors'

/**
 * The most UTF-8 bytes of a text key Postgres keeps in a btree index entry: 2,704 bytes a tuple, less its 8-byte header
 * and the 4-byte header of a long text value. Over it, Postgres refuses the write with a raw driver error.
 */
export const IAM_PG_MAX_KEY_BYTES = 2692

/**
 * Throws `IAM_ENGINE_PARAM_INVALID` (`too-long`, with the byte count as `length`) for a `value` over
 * {@link IAM_PG_MAX_KEY_BYTES} UTF-8 bytes, which a Postgres primary key cannot hold.
 */
export function iamAssertPgKeyFits(name: string, value: string): void {
  // A UTF-16 code unit is at most 3 bytes of UTF-8, so a shorter value cannot be over.
  if (value.length * 3 <= IAM_PG_MAX_KEY_BYTES) return
  const length = new TextEncoder().encode(value).length
  if (length > IAM_PG_MAX_KEY_BYTES) throwIamError('IAM_ENGINE_PARAM_INVALID', { name, reason: 'too-long', length })
}
