// A condition's operand must be present and match the operator's type, and a `matches` pattern must compile.
import { describe, expect, it } from 'vitest'
import { POLICY_JSON_SCHEMA } from '../../schema'
import { validatePolicy } from '../validate'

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
