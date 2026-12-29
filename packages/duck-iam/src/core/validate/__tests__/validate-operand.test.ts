// A condition's operand must be present and match the operator's type, and a `matches` pattern must compile.
import { describe, expect, it } from 'vitest'
import { POLICY_JSON_SCHEMA } from '../../schema'
import { parsePolicyRow, validatePolicy } from '../validate'

function policyWithCondition(condition: unknown): unknown {
  return {
    id: 'p',
    name: 'p',
    algorithm: 'first-match',
    rules: [
      {
        id: 'r',
        effect: 'allow',
        priority: 1,
        actions: ['read'],
        resources: ['doc'],
        conditions: { all: [condition] },
      },
    ],
  }
}

function codesFor(condition: unknown): string[] {
  return validatePolicy(policyWithCondition(condition)).issues.map((i) => i.code)
}

describe('condition operand presence', () => {
  // SECURITY: `JSON.stringify` drops `undefined`, so adapters return this shape, and a `null` operand equals a
  // missing attribute.
  it.each(['eq', 'neq', 'in', 'nin', 'contains', 'not_contains', 'matches', 'gt', 'before'])(
    'rejects "%s" with no value',
    (operator) => {
      expect(codesFor({ field: 'subject.attributes.dept', operator })).toContain('MISSING_VALUE')
    },
  )

  it('rejects an explicitly undefined value the same way', () => {
    expect(codesFor({ field: 'subject.attributes.dept', operator: 'eq', value: undefined })).toContain('MISSING_VALUE')
  })

  it.each(['exists', 'not_exists'])('accepts "%s" with no value', (operator) => {
    expect(codesFor({ field: 'subject.attributes.dept', operator })).toEqual([])
  })
})

describe('condition operand type', () => {
  // A non-array operand can't express a list, so "allow unless denylisted" has nothing to compare against.
  it.each(['in', 'nin', 'subset_of', 'superset_of'])('rejects a string operand on "%s"', (operator) => {
    expect(codesFor({ field: 'subject.attributes.dept', operator, value: 'eng' })).toContain('OPERAND_TYPE_MISMATCH')
  })

  it.each(['gt', 'gte', 'lt', 'lte'])('rejects a string operand on "%s"', (operator) => {
    expect(codesFor({ field: 'subject.attributes.age', operator, value: '18' })).toContain('OPERAND_TYPE_MISMATCH')
  })

  it.each(['starts_with', 'ends_with', 'matches'])('rejects a numeric operand on "%s"', (operator) => {
    expect(codesFor({ field: 'subject.attributes.dept', operator, value: 1 })).toContain('OPERAND_TYPE_MISMATCH')
  })

  it('accepts well-typed operands', () => {
    expect(codesFor({ field: 'subject.attributes.dept', operator: 'in', value: ['eng'] })).toEqual([])
    expect(codesFor({ field: 'subject.attributes.age', operator: 'gt', value: 18 })).toEqual([])
    expect(codesFor({ field: 'subject.attributes.dept', operator: 'starts_with', value: 'en' })).toEqual([])
    expect(codesFor({ field: 'subject.attributes.at', operator: 'before', value: '2020-01-01T00:00:00Z' })).toEqual([])
  })

  // A `$`-prefixed operand resolves from the request, so its type is unknowable
  // until evaluation and must not be rejected here.
  it('exempts $-resolved operands from the type check', () => {
    expect(codesFor({ field: 'subject.attributes.dept', operator: 'in', value: '$subject.attributes.depts' })).toEqual(
      [],
    )
  })
})

/** `items` after a hole, which JSON writes as `null`. */
function afterHole(...items: unknown[]): unknown[] {
  const list: unknown[] = []
  list.length = 1
  list.push(...items)
  return list
}

// SECURITY: every adapter but memory writes a row as JSON, which writes NaN, Infinity and a hole as `null`. `eq null`
// and `in [null]` match a subject that lacks the attribute, so the store held a rule that granted more than the one
// checked. Each is refused where the operand is, read by index so that a hole is seen.
describe('an operand that JSON would write as null', () => {
  it.each<[string, unknown]>([
    ['eq', Number.NaN],
    ['neq', Number.NaN],
    ['eq', Number.POSITIVE_INFINITY],
    ['contains', Number.NEGATIVE_INFINITY],
    ['gt', Number.NaN],
    ['lte', Number.POSITIVE_INFINITY],
    ['before', Number.POSITIVE_INFINITY],
    ['in', [Number.NaN, 7]],
    ['in', [Number.POSITIVE_INFINITY, 'eng']],
    ['in', afterHole('eng')],
    ['nin', afterHole('banned')],
    ['subset_of', afterHole('a')],
    ['superset_of', ['a', Number.NaN]],
  ])('refuses "%s" with %o at the operand', (operator, value) => {
    const { issues } = validatePolicy(policyWithCondition({ field: 'subject.attributes.team', operator, value }))
    expect(issues).toContainEqual(
      expect.objectContaining({ code: 'OPERAND_TYPE_MISMATCH', path: 'rules[0].conditions.all[0].value' }),
    )
  })

  it('a hole at the end of a list is seen too', () => {
    const list: unknown[] = ['eng']
    list.length = 2
    expect(codesFor({ field: 'subject.attributes.team', operator: 'in', value: list })).toContain(
      'OPERAND_TYPE_MISMATCH',
    )
  })

  // Control: JSON writes these as they are.
  it('accepts null, zero, a fraction and the largest number, alone and in a list', () => {
    for (const value of [null, 0, -0, 1.5, Number.MAX_VALUE, -Number.MAX_VALUE]) {
      expect(codesFor({ field: 'subject.attributes.team', operator: 'eq', value })).toEqual([])
      expect(codesFor({ field: 'subject.attributes.team', operator: 'in', value: [value, 'eng'] })).toEqual([])
    }
    expect(codesFor({ field: 'subject.attributes.age', operator: 'gt', value: -1e308 })).toEqual([])
  })
})

// The message said `expects a number value` for `NaN`, which names no problem, and nothing of where a list goes wrong.
describe('the operand type message names what is wrong', () => {
  it.each<[string, unknown, string]>([
    ['gt', Number.NaN, 'Operator "gt" expects a finite number; the value is NaN'],
    ['gt', '18', 'Operator "gt" expects a finite number; the value is a string'],
    [
      'in',
      [1, Number.POSITIVE_INFINITY],
      'Operator "in" expects a list of strings, booleans, null or finite numbers; the value holds Infinity at index 1',
    ],
    [
      'nin',
      afterHole('banned'),
      'Operator "nin" expects a list of strings, booleans, null or finite numbers; the value has a hole at index 0',
    ],
    ['eq', Number.NaN, 'Operator "eq" expects a string, a boolean, null or a finite number; the value is NaN'],
    ['ends_with', 1, 'Operator "ends_with" expects a string; the value is a number'],
    ['after', true, 'Operator "after" expects a finite number or a date string; the value is a boolean'],
  ])('%s with %o', (operator, value, message) => {
    const { issues } = validatePolicy(policyWithCondition({ field: 'subject.attributes.team', operator, value }))
    expect(issues).toEqual([expect.objectContaining({ code: 'OPERAND_TYPE_MISMATCH', message })])
  })
})

// SECURITY: the evaluator read a date and time with no offset in the zone of the server, and text that is no date as
// one, and validatePolicy took any text. A literal the evaluator refuses is refused here too.
describe('a before or after literal that is not a date in a form the evaluator reads', () => {
  it.each([
    ['soon', /the value is text that is not a date; write YYYY-MM-DD/],
    ['1', /the value is text that is not a date/],
    ['2027-02-30', /the value is text that is not a date/],
    ['July 4, 2026', /the value is text that is not a date/],
    ['2026-07-04T10:00:00', /the value is a date and time with no offset.*add Z or an offset/],
  ])('refuses %s', (value, message) => {
    for (const operator of ['before', 'after']) {
      const { issues } = validatePolicy(policyWithCondition({ field: 'subject.attributes.at', operator, value }))
      expect(issues).toEqual([
        expect.objectContaining({ code: 'OPERAND_TYPE_MISMATCH', message: expect.stringMatching(message) }),
      ])
    }
  })

  it.each<unknown>(['2026-07-04', '2026-07-04T10:00:00Z', '2026-07-04 10:00:00+02:00', 0, 1_782_000_000_000])(
    'CONTROL: accepts %s',
    (value) => {
      expect(codesFor({ field: 'subject.attributes.at', operator: 'before', value })).toEqual([])
    },
  )

  // 6.0.0 took any text here. An adapter that cannot read a row throws for the whole store, so such a row is read, and
  // the evaluator refuses the literal on its own.
  it('a stored row that holds one is still read', () => {
    const row = policyWithCondition({ field: 'subject.attributes.at', operator: 'before', value: '2026-07-04T10:00' })
    expect(validatePolicy(row).valid).toBe(false)
    expect(parsePolicyRow(row)).toBe(row)
    // CONTROL: a literal 6.0.0 refused as well is still not read.
    expect(
      parsePolicyRow(policyWithCondition({ field: 'subject.attributes.at', operator: 'before', value: true })),
    ).toBe(null)
  })
})

describe('matches pattern compilability', () => {
  // An uncompilable pattern is refused at evaluation (Indeterminate), so catch it where the author sees it.
  it('rejects a pattern that will not compile', () => {
    expect(codesFor({ field: 'subject.attributes.ua', operator: 'matches', value: '[unclosed' })).toContain(
      'ERR_REGEX_INVALID',
    )
  })

  it('accepts a compilable pattern', () => {
    expect(codesFor({ field: 'subject.attributes.ua', operator: 'matches', value: '^curl' })).toEqual([])
  })
})

/** Walks the schema literal by runtime narrowing, so a new `allOf` branch cannot shift a positional read. */
function readPath(node: unknown, path: readonly string[]): unknown {
  let current = node
  for (const key of path) {
    if (typeof current !== 'object' || current === null) return undefined
    current = Reflect.get(current, key)
  }
  return current
}

/** The operators one `if`/`then` branch constrains, or `[]` for the presence branch. */
function branchOperators(branch: unknown): string[] {
  const list = readPath(branch, ['if', 'properties', 'operator', 'enum'])
  return Array.isArray(list) ? list.filter((v) => typeof v === 'string') : []
}

/** The single operand type a branch declares; `null` for the multi-type and length-only branches. */
function declaredKind(branch: unknown): string | null {
  const value = readPath(branch, ['then', 'properties', 'value'])
  const oneOf = readPath(value, ['oneOf'])
  const type = Array.isArray(oneOf) ? readPath(oneOf[0], ['type']) : readPath(value, ['type'])
  return typeof type === 'string' ? type : null
}

// The validator and the published schema state one rule, so drive the validator from the schema to catch drift.
describe('POLICY_JSON_SCHEMA agrees with the validator', () => {
  it('exempts exactly exists/not_exists from requiring a value', () => {
    const exempt = POLICY_JSON_SCHEMA.$defs.condition.allOf
      .map((branch) => readPath(branch, ['if', 'properties', 'operator', 'not', 'enum']))
      .find((value) => Array.isArray(value))
    expect(exempt).toEqual(['exists', 'not_exists'])
  })

  it('rejects a wrongly-typed operand for every operator the schema constrains', () => {
    const wrongOperand: Record<string, unknown> = { array: 'x', number: 'x', string: 1 }
    let checked = 0
    for (const branch of POLICY_JSON_SCHEMA.$defs.condition.allOf) {
      // `before`/`after` declare two types and the length branches declare none;
      // any scalar satisfies the first and every type the second.
      const kind = declaredKind(branch)
      if (kind === null || !(kind in wrongOperand)) continue
      for (const operator of branchOperators(branch)) {
        checked++
        expect(codesFor({ field: 'subject.attributes.x', operator, value: wrongOperand[kind] })).toContain(
          'OPERAND_TYPE_MISMATCH',
        )
      }
    }
    // Without this the loop would pass by covering nothing.
    expect(checked).toBe(11)
  })
})

// An entry of an `in` list is compared as the text it is. `in ['$subject.id']` read as a path, so a deny written that
// way never fired, and nothing said so.
describe('a `$` path inside an `in` or `nin` list', () => {
  it.each([
    ['in', '$subject.id'],
    ['nin', '$resource.attributes.ownerId'],
    ['in', '$environment.region'],
  ])('warns for %s %s, pointing at eq', (operator, entry) => {
    const result = validatePolicy(
      policyWithCondition({ field: 'resource.attributes.ownerId', operator, value: ['alice', entry] }),
    )
    expect(result.valid).toBe(true)
    expect(result.issues).toEqual([
      expect.objectContaining({
        code: 'UNRESOLVABLE_VALUE',
        message: expect.stringContaining('"eq"'),
        path: 'rules[0].conditions.all[0].value[1]',
        type: 'warning',
      }),
    ])
  })

  it('says nothing for plain ids, or a `$` that names no root of the request', () => {
    for (const value of [['alice', 'bob'], ['$admin', '$5'], []]) {
      expect(validatePolicy(policyWithCondition({ field: 'subject.roles', operator: 'in', value })).issues).toEqual([])
    }
  })
})
