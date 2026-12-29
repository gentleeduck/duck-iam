import { describe, expect, it } from 'vitest'
import { iamDuplicateJsonKey, iamDuplicateKeyReport } from '../rows'

describe('iamDuplicateJsonKey', () => {
  it.each<[string, string | null]>([
    ['{"a":1,"a":2}', 'a'],
    ['{"a":{"b":1},"c":{"b":2}}', null],
    ['[{"a":1},{"a":2}]', null],
    ['{"x":[{"a":1,"a":2}]}', 'a'],
    ['{"a":"\\"a\\":","b":1}', null],
    ['{"a\\\\":1,"a\\\\":2}', 'a\\'],
    ['{"a":1,"\\u0061":2}', 'a'],
    ['{"a":[1,"a",{"b":[]}],"b":{}}', null],
    ['{"a":{},"b":{"a":1},"a":3}', 'a'],
    ['{}', null],
    ['"a"', null],
    ['[[],[{}],{"k":[{"k":1}]}]', null],
  ])('%s', (text, key) => {
    expect(() => JSON.parse(text)).not.toThrow()
    expect(iamDuplicateJsonKey(text)).toBe(key)
  })

  it('reports a long key cut short', () => {
    expect(iamDuplicateKeyReport('k'.repeat(1000)).length).toBeLessThan(240)
  })
})
