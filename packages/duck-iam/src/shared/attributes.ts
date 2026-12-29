import { throwIamError } from '../core/errors'
import { type IamPrimitives, iamIsAttributeValue } from '../core/types'
import { isWellFormedText } from './well-formed'

/**
 * Adapter-boundary guard for `setSubjectAttributes`, and for a grant's `attributes` where an adapter stores them: refuses
 * what {@link iamAttributesProblem} finds, with the same error on every adapter.
 */
export function iamAssertAttributesParam(
  adapter: string,
  subjectId: string,
  attrs: unknown,
): asserts attrs is IamPrimitives.Attributes {
  const problem = iamAttributesProblem(attrs)
  if (problem !== undefined) throwIamError('IAM_ATTRIBUTES_INVALID', { adapter, subjectId, ...problem })
}

/** What is wrong with an attribute bag a write was handed. A value's problem names the key that holds it. */
export type IamAttributesProblem =
  | { readonly reason: 'not-object'; readonly got: string }
  | { readonly reason: 'not-plain' | 'forbidden-key' }
  | { readonly reason: 'not-storable' | 'not-finite'; readonly key: string }

/**
 * What stops `attrs` from being stored as it is, or `undefined` when nothing does. The one check of a bag that
 * `engine.admin` and every adapter run before a write.
 * SECURITY: a bag a write takes must read back as it was written, or a deny that tests it stops applying:
 * - Not an object: a string would spread into per-character keys.
 * - Not plain: every adapter copies own enumerable fields, so a getter of a class, a `Map`'s entries, a field that is
 *   not enumerable and a symbol key were dropped.
 * - `__proto__`: assigning it sets the prototype, while `JSON.parse` makes it an own key.
 * - Not storable, as {@link iamIsAttributeValue} says, or a list with a hole: JSON drops `undefined` and writes a hole
 *   as `null`, and a value nested past a flat record made the file, SQL and Prisma adapters read the whole bag as
 *   corrupt, so the next `setAttributes` merged onto `{}` and dropped what the bag held, such as `suspended`.
 * - Not finite: every store but memory writes `NaN`, `Infinity` and `-Infinity` as `null`.
 * - Text, in a key or a value, holding U+0000 or half a surrogate pair: Postgres refuses U+0000 in `text` and `jsonb`
 *   and MySQL half a pair, each with raw driver text that failed the whole write, a suspension sent with it, and
 *   node:sqlite cut the text at U+0000. Such a value is `not-storable`, under the key that holds it.
 * NOTE: `iamIsScalar` takes any number, as the reads and the conditions do, so the finite check is this guard's own.
 * PERF: a write only, never a check.
 */
export function iamAttributesProblem(attrs: unknown): IamAttributesProblem | undefined {
  if (typeof attrs !== 'object' || attrs === null || Array.isArray(attrs)) {
    return { reason: 'not-object', got: attrs === null ? 'null' : Array.isArray(attrs) ? 'array' : typeof attrs }
  }
  if (!isPlainRecord(attrs)) return { reason: 'not-plain' }
  if (hasForbiddenAttributeKey(attrs)) return { reason: 'forbidden-key' }
  for (const key of Object.keys(attrs)) {
    const value: unknown = (attrs as Record<string, unknown>)[key]
    if (!storableText(key) || !iamIsAttributeValue(value) || !keptAsGiven(value) || !textStorableThroughout(value)) {
      return { key, reason: 'not-storable' }
    }
    if (!finiteThroughout(value)) return { key, reason: 'not-finite' }
  }
  return undefined
}

/** Whether `value` is an object whose prototype is `Object.prototype` or none, with only enumerable text keys. */
function isPlainRecord(value: object): boolean {
  const proto: unknown = Object.getPrototypeOf(value)
  if (proto !== Object.prototype && proto !== null) return false
  return Reflect.ownKeys(value).length === Object.keys(value).length
}

/** Whether a value {@link iamIsAttributeValue} takes holds nothing a copy or JSON leaves out: a hole, a hidden key. */
function keptAsGiven(value: IamPrimitives.AttributeValue): boolean {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) if (!Object.hasOwn(value, i)) return false
    return true
  }
  return typeof value !== 'object' || value === null || isPlainRecord(value)
}

/** Whether `text` holds neither U+0000 nor half of a surrogate pair, which some store refuses or cuts. */
function storableText(text: string): boolean {
  return !text.includes('\u0000') && isWellFormedText(text)
}

/** Whether every text in `value`, alone, in a list, or a key or value of a record, is {@link storableText}. */
function textStorableThroughout(value: IamPrimitives.AttributeValue): boolean {
  if (typeof value === 'string') return storableText(value)
  if (typeof value !== 'object' || value === null) return true
  if (Array.isArray(value)) return value.every((item) => typeof item !== 'string' || storableText(item))
  for (const [key, item] of Object.entries(value)) {
    if (!storableText(key) || (typeof item === 'string' && !storableText(item))) return false
  }
  return true
}

/** Whether every number in `value`, alone, in a list or in a record, is finite. */
function finiteThroughout(value: IamPrimitives.AttributeValue): boolean {
  if (typeof value === 'number') return Number.isFinite(value)
  if (typeof value !== 'object' || value === null) return true
  for (const item of Array.isArray(value) ? value : Object.values(value)) {
    if (typeof item === 'number' && !Number.isFinite(item)) return false
  }
  return true
}

/**
 * The one attribute name that cannot round-trip: assigning `__proto__` sets the prototype, while `JSON.parse` makes it
 * an own key.
 */
const FORBIDDEN_ATTRIBUTE_KEY = '__proto__'

/** Does this bag carry the one key that cannot survive a round trip intact? */
function hasForbiddenAttributeKey(value: object): boolean {
  return Object.hasOwn(value, FORBIDDEN_ATTRIBUTE_KEY)
}

/** Re-exported: this module's own predicate for a storable attribute value, defined once in `core/types`. */
export { iamIsAttributeValue }

/**
 * Narrows a stored bag to {@link IamPrimitives.Attributes}, or returns `null` when any entry is not storable.
 * SECURITY: refuses the whole bag, not just bad keys; an absent attribute retires every deny rule testing it. Refuses an
 * object of another prototype too: node:sqlite hands a SQLite BLOB over as a `Uint8Array`, which read as a bag of byte
 * indices, so the deny on `suspended` missed with no report.
 *
 * @param value - The bag as it came out of storage.
 * @returns The narrowed bag, or `null` if `value` is not a flat attribute bag.
 */
export function iamNarrowAttributes(value: unknown): IamPrimitives.Attributes | null {
  if (!isPlainObject(value)) return null
  // SECURITY: a `__proto__` key cannot be stored as itself, so refuse the bag rather than read its contents as absent.
  if (hasForbiddenAttributeKey(value)) return null
  const out: IamPrimitives.Attributes = {}
  for (const [key, entry] of Object.entries(value)) {
    if (!iamIsAttributeValue(entry)) return null
    // SECURITY: not `out[key] = entry`, which for `__proto__` runs the inherited setter and makes the value the bag's
    // prototype; `defineProperty` always stores an own data property.
    Object.defineProperty(out, key, { configurable: true, enumerable: true, value: entry, writable: true })
  }
  return out
}

/** Whether `value` is an object of prototype `Object.prototype` or none, as `JSON.parse` and every driver make one. */
function isPlainObject(value: unknown): value is object {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const proto: unknown = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

/**
 * The bag a shallow-merging write of `patch` may build on, when the stored bag is one {@link iamNarrowAttributes}
 * refuses: each entry it would take, provided `patch` names every key it would not. `null` when `stored` is no plain
 * object, so nothing of it reads, or when `patch` leaves such a key out.
 * SECURITY: a write merged onto `{}` dropped every key of a corrupt bag, a hand-edited or 6.0.0 nested value beside
 * `suspended` among them, so the deny on `suspended` lapsed. A write that names each refused key repairs the bag and
 * keeps the rest; any other is refused, and the row is repaired by hand.
 */
export function iamRepairableAttributes(
  stored: unknown,
  patch: IamPrimitives.Attributes,
): IamPrimitives.Attributes | null {
  if (!isPlainObject(stored)) return null
  const kept: IamPrimitives.Attributes = {}
  for (const [key, entry] of Object.entries(stored)) {
    if (key !== FORBIDDEN_ATTRIBUTE_KEY && iamIsAttributeValue(entry)) {
      Object.defineProperty(kept, key, { configurable: true, enumerable: true, value: entry, writable: true })
    } else if (!Object.hasOwn(patch, key)) {
      return null
    }
  }
  return kept
}

/**
 * A caller-owned copy of an attribute bag, one level deep: as deep as {@link IamPrimitives.AttributeValue} goes.
 * WARN: a plain spread aliases nested arrays and records; in-memory adapters copy on both read and write.
 *
 * @returns A copy that shares no mutable object with `attrs`.
 */
export function iamCopyAttributes(attrs: IamPrimitives.Attributes): IamPrimitives.Attributes {
  const out: IamPrimitives.Attributes = {}
  for (const [key, value] of Object.entries(attrs)) {
    if (Array.isArray(value)) out[key] = [...value]
    else if (value !== null && typeof value === 'object') out[key] = { ...value }
    else out[key] = value
  }
  return out
}
