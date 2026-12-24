// Pins the operand type each operator accepts; the evaluator applies the same table on read and throws.
import { describe, expect, it } from 'vitest'
import { evalCondition } from '../../conditions/conditions.libs'
import type { IamRequest } from '../../types'
import { validatePolicy } from '../validate'
import { VALID_OPERATORS } from '../validate.libs'

type OperandKind = 'any' | 'array' | 'number' | 'scalar' | 'string' | 'temporal' | 'none'

// NOTE: written out, not imported from `OPERAND_TYPES`: a test reading the table it checks can't catch an edit to it.
const EXPECTED_OPERAND: Readonly<Record<string, OperandKind>> = {
  after: 'temporal',
  before: 'temporal',
  // `contains`/`not_contains` ask array membership, so the operand is the scalar looked for, not anything.
  contains: 'scalar',
  ends_with: 'string',
  // `eq`/`neq` are `f === v`, so a non-scalar operand compares by reference and can never match.
  eq: 'scalar',
  exists: 'none',
  gt: 'number',
  gte: 'number',
  in: 'array',
  lt: 'number',
  lte: 'number',
  matches: 'string',
  neq: 'scalar',
  nin: 'array',
  not_contains: 'scalar',
  not_exists: 'none',
  starts_with: 'string',
  subset_of: 'array',
  superset_of: 'array',
}

/** The operand samples the matrix runs; `MISSING` stands for a key that is absent. */
const MISSING = Symbol('missing')

/** `items` after a hole, which JSON writes as `null`. */
function afterHole(...items: unknown[]): unknown[] {
  const list: unknown[] = []
  list.length = 1
  list.push(...items)
  return list
}

const SAMPLES: readonly [string, unknown][] = [
  ['a string', 'x'],
  ['a number', 1],
  ['a boolean', true],
  ['null', null],
  ['an array', ['a']],
  // The container being an array was never enough: membership compares elements,
  // so an array of non-scalars matched nothing by reference and retired the rule.
  ['an array of objects', [{ a: 1 }]],
  ['an array of arrays', [['a']]],
  ['an object', { a: 1 }],
  ['a $-reference', '$subject.attributes.other'],
  ['nothing', MISSING],
  // JSON writes each of these as `null`, and `eq null` and `in [null]` match a subject that lacks the attribute.
  ['NaN', Number.NaN],
  ['Infinity', Number.POSITIVE_INFINITY],
  ['-Infinity', Number.NEGATIVE_INFINITY],
  ['an array holding NaN', [Number.NaN, 'a']],
  ['an array holding Infinity', [Number.POSITIVE_INFINITY, 'a']],
  ['an array with a hole', afterHole('a')],
  ['an array holding null', [null, 'a']],
  // `before` and `after` read a date, or a date and time with an offset, and nothing else.
  ['a date', '2026-07-04'],
  ['a date and time', '2026-07-04T10:00:00Z'],
  ['a date and time with no offset', '2026-07-04T10:00:00'],
]

/** The samples above that `before` and `after` read as a point in time. */
const DATE_SAMPLES: ReadonlySet<unknown> = new Set(['2026-07-04', '2026-07-04T10:00:00Z'])

/** The model's own scalar test, kept separate from the product's: a number must be finite, as JSON writes it. */
function isScalarSample(value: unknown): boolean {
  if (typeof value === 'number') return Number.isFinite(value)
  return value === null || typeof value === 'string' || typeof value === 'boolean'
}

/** Every item read by index, as JSON writes them, so a hole is read as `undefined`. */
function isListSample(value: unknown): boolean {
  if (!Array.isArray(value)) return false
  for (let i = 0; i < value.length; i++) if (!isScalarSample(value[i])) return false
  return true
}

function satisfies(kind: OperandKind, value: unknown): boolean {
  // `exists` / `not_exists` read only the field, so any operand - or none - is fine.
  if (kind === 'none') return true
  // A `$`-prefixed string resolves from the request, so its type is unknowable here.
  if (typeof value === 'string' && value.startsWith('$')) return true
  if (value === MISSING) return false
  switch (kind) {
    case 'any':
      return true
    case 'array':
      return isListSample(value)
    case 'number':
      return typeof value === 'number' && Number.isFinite(value)
    case 'scalar':
      return isScalarSample(value)
    case 'string':
      return typeof value === 'string'
    case 'temporal':
      return (typeof value === 'number' && Number.isFinite(value)) || DATE_SAMPLES.has(value)
  }
}

function accepts(operator: string, value: unknown): boolean {
  const condition: Record<string, unknown> = { field: 'subject.attributes.x', operator }
  if (value !== MISSING) condition.value = value
  return validatePolicy({
    algorithm: 'first-match',
    id: 'p',
    name: 'p',
    rules: [
      {
        actions: ['read'],
        conditions: { all: [condition] },
        effect: 'allow',
        id: 'r',
        priority: 1,
        resources: ['post'],
      },
    ],
  }).valid
}

const MATRIX = [...VALID_OPERATORS].flatMap((operator) =>
  SAMPLES.map(([label, value]): [string, string, unknown] => [operator, label, value]),
)

describe('operator x operand type', () => {
  it('covers every operator the evaluator supports', () => {
    expect(Object.keys(EXPECTED_OPERAND).sort()).toEqual([...VALID_OPERATORS].sort())
    expect(MATRIX).toHaveLength(19 * SAMPLES.length)
  })

  it.each(MATRIX)('%s with %s', (operator, _label, value) => {
    const kind = EXPECTED_OPERAND[operator] ?? 'any'
    // The one type-satisfying operand still refused: a `$`-sourced `matches` pattern is a ReDoS vector (see
    // `matches-pattern-agreement.test.ts`). `satisfies` models types only, so the exception lives here.
    const inertUserSourcedPattern = operator === 'matches' && typeof value === 'string' && value.startsWith('$')
    expect(accepts(operator, value)).toBe(satisfies(kind, value) && !inertUserSourcedPattern)
  })
})

// The first two are the permissive cases; both are reachable without the validator, so the evaluator throws.
describe('the verdicts a malformed operand would produce', () => {
  const req: IamRequest.IAccessRequest = {
    action: 'read',
    environment: {},
    resource: { attributes: {}, type: 'post' },
    subject: { attributes: { groups: ['staff'], tier: 'gold' }, id: 'u1', roles: [] },
  }

  it('`nin` with a non-array operand throws rather than admitting everyone', () => {
    // SECURITY: Indeterminate, not a `true` that admits every denylisted subject; the caller fails closed on it.
    expect(() => evalCondition(req, { field: 'subject.attributes.tier', operator: 'nin', value: 'gold' })).toThrow(
      'IAM_CONDITION_OPERAND_TYPE',
    )
    expect(accepts('nin', 'gold')).toBe(false)
  })

  it('`eq` with a missing operand throws rather than matching every absent attribute', () => {
    // `JSON.stringify` drops `undefined`, and a `null` operand would equal any absent attribute.
    expect(() => evalCondition(req, { field: 'subject.attributes.absent', operator: 'eq' })).toThrow(
      'IAM_CONDITION_OPERAND_TYPE',
    )
    expect(accepts('eq', MISSING)).toBe(false)
  })

  it('`not_contains` on an absent field still returns true - that is the field, not the operand', () => {
    // An empty list contains nothing, and the operand is well-formed, so this is answerable.
    expect(evalCondition(req, { field: 'subject.attributes.absent', operator: 'not_contains', value: 'staff' })).toBe(
      true,
    )
  })

  it('`contains` on a string-typed field is refused rather than matching a substring', () => {
    expect(() => evalCondition(req, { field: 'subject.attributes.tier', operator: 'contains', value: 'gol' })).toThrow(
      'IAM_CONDITION_OPERAND_TYPE',
    )
  })

  // SECURITY: a row seeded past the validator, or written before it refused these, still holds the value JSON would
  // write as `null`. It is refused when it is read too, so no store answers it as `null`.
  it.each<[string, unknown]>([
    ['eq', Number.NaN],
    ['neq', Number.NaN],
    ['eq', Number.POSITIVE_INFINITY],
    ['gt', Number.NEGATIVE_INFINITY],
    ['in', [Number.POSITIVE_INFINITY, 'gold']],
    ['in', afterHole('gold')],
    ['nin', afterHole('banned')],
  ])('`%s` with %o throws rather than answering as JSON would read it back', (operator, value) => {
    for (const field of ['subject.attributes.tier', 'subject.attributes.absent']) {
      expect(() => evalCondition(req, { field, operator: operator as 'eq', value: value as never })).toThrow(
        'IAM_CONDITION_OPERAND_TYPE',
      )
    }
  })

  // Control: without this, the clauses above pass on an evaluator that throws on everything.
  it('control: well-formed operands answer correctly', () => {
    expect(evalCondition(req, { field: 'subject.attributes.tier', operator: 'nin', value: ['gold'] })).toBe(false)
    expect(evalCondition(req, { field: 'subject.attributes.tier', operator: 'nin', value: ['silver'] })).toBe(true)
    expect(evalCondition(req, { field: 'subject.attributes.groups', operator: 'contains', value: 'staff' })).toBe(true)
    expect(evalCondition(req, { field: 'subject.attributes.tier', operator: 'eq', value: 'gold' })).toBe(true)
    expect(evalCondition(req, { field: 'subject.attributes.tier', operator: 'in', value: [null, 'gold'] })).toBe(true)
    expect(evalCondition(req, { field: 'subject.attributes.absent', operator: 'in', value: [null, 'gold'] })).toBe(true)
  })
})
