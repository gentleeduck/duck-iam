/**
 * Whether `proto` is an `Object.prototype`: this realm's, or another realm's, as a plain object made by `vm`, an iframe
 * or a test runner's `structuredClone` has. Another realm's is told by having no prototype and an `isPrototypeOf` of
 * its own; an object made with `Object.create(null)` to be a prototype holds no such method.
 * NOTE: such a prototype holds no option, field or seed of the library's, so the checks stop at it as they stop at
 * this realm's, and nothing below it is read either.
 */
export function iamIsObjectPrototype(proto: unknown): boolean {
  if (proto === Object.prototype) return true
  return (
    typeof proto === 'object' &&
    proto !== null &&
    Object.getPrototypeOf(proto) === null &&
    Object.hasOwn(proto, 'isPrototypeOf')
  )
}

/**
 * Whether `value` is a plain record: an object whose prototype is an {@link iamIsObjectPrototype} or none, whose text
 * keys are all enumerable. A symbol key is passed over, as no condition, store or JSON reads one.
 * SECURITY: a text key that is not enumerable is refused, as a copy and JSON leave it out while the caller meant it.
 */
export function iamIsPlainRecord(value: unknown): value is object {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const proto: unknown = Object.getPrototypeOf(value)
  if (proto !== null && !iamIsObjectPrototype(proto)) return false
  return Object.getOwnPropertyNames(value).length === Object.keys(value).length
}
