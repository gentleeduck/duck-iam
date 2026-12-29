import { describe, expect, it } from 'vitest'
import { iamIsAttributeValue, iamNarrowAttributes, iamRepairableAttributes } from '../attributes'

describe('iamIsAttributeValue', () => {
  it.each([
    ['a string', 'x'],
    ['a number', 1],
    ['zero', 0],
    ['a boolean', false],
    ['null', null],
    ['an array of scalars', ['a', 1, true, null]],
    ['an empty array', []],
    ['a flat record of scalars', { a: 1, b: 'two' }],
    ['an empty record', {}],
  ])('accepts %s', (_label, value) => {
    expect(iamIsAttributeValue(value)).toBe(true)
  })

  it.each([
    ['a nested object', { a: { b: 1 } }],
    ['an array of objects', [{ a: 1 }]],
    ['an array of arrays', [[1]]],
    ['a record holding an array', { a: [1] }],
    ['undefined', undefined],
    ['a function', () => 1],
    ['a Date', new Date(0)],
  ])('rejects %s', (_label, value) => {
    expect(iamIsAttributeValue(value)).toBe(false)
  })
})

describe('iamNarrowAttributes', () => {
  it('returns a fresh bag for a valid one', () => {
    const source = { level: 5, tags: ['a', 'b'], tier: 'gold' }
    const out = iamNarrowAttributes(source)
    expect(out).toEqual(source)
    expect(out).not.toBe(source)
  })

  it.each([
    ['a string', '"abc"'],
    ['an array', '[1]'],
    ['null', 'null'],
    ['a number', '7'],
  ])('rejects %s as a bag', (_label, json) => {
    expect(iamNarrowAttributes(JSON.parse(json))).toBeNull()
  })

  // Dropping only the bad key would make it read as absent, which retires every deny rule testing it.
  it('refuses the whole bag when one value is not storable', () => {
    expect(iamNarrowAttributes({ nested: { deep: { deeper: 1 } }, tier: 'gold' })).toBeNull()
  })

  // Only `JSON.parse` makes `__proto__` an own key, which is how a stored row carries one.
  it('refuses the whole bag when it has a `__proto__` key', () => {
    expect(iamNarrowAttributes(JSON.parse('{"__proto__": {"admin": true}, "tier": "gold"}'))).toBeNull()
    expect(iamNarrowAttributes(JSON.parse('{"__proto__": 1}'))).toBeNull()
  })

  it('control: the same bag without the bad key is accepted', () => {
    expect(iamNarrowAttributes({ tier: 'gold' })).toEqual({ tier: 'gold' })
  })

  // SECURITY: node:sqlite hands a SQLite BLOB over as a Uint8Array, which read as a bag of byte indices, so the deny on
  // `suspended` missed with no report.
  it.each<[string, unknown]>([
    ['the bytes of a BLOB', new TextEncoder().encode('{"suspended":true}')],
    ['a Buffer', Buffer.from('{"suspended":true}')],
    ['a Map', new Map([['suspended', true]])],
    ['a Date', new Date(0)],
    [
      'an object of a class',
      new (class Bag {
        suspended = true
      })(),
    ],
  ])('refuses %s, an object of another prototype', (_label, value) => {
    expect(iamNarrowAttributes(value)).toBeNull()
  })

  it('control: accepts a bag with no prototype', () => {
    const bag = Object.assign(Object.create(null) as object, { tier: 'gold' })
    expect(iamNarrowAttributes(bag)).toEqual({ tier: 'gold' })
  })
})

describe('iamRepairableAttributes', () => {
  const corrupt = { prefs: { theme: { dark: true } }, suspended: true }

  it('refuses a patch that leaves out a key the read refuses', () => {
    expect(iamRepairableAttributes(corrupt, { tier: 'pro' })).toBeNull()
  })

  it('keeps every key that reads, once the patch names each key the read refuses', () => {
    expect(iamRepairableAttributes(corrupt, { prefs: null })).toEqual({ suspended: true })
  })

  it.each<[string, unknown]>([
    ['text that did not parse', '{"suspended":'],
    ['an array', ['suspended']],
    ['null', null],
    ['the bytes of a BLOB', new TextEncoder().encode('{"suspended":true}')],
  ])('refuses any patch onto %s, of which nothing reads', (_label, stored) => {
    expect(iamRepairableAttributes(stored, { suspended: true })).toBeNull()
  })

  it('keeps a `__proto__` key out of the bag it builds, and asks the patch to name it', () => {
    const stored: unknown = JSON.parse('{"__proto__": {"admin": true}, "suspended": true}')
    expect(iamRepairableAttributes(stored, { suspended: true })).toBeNull()
  })
})
