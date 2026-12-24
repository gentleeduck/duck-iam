import { describe, expect, it } from 'vitest'
import { IamError, metaOf } from '../../errors'
import { evalConditionGroup, evaluateOperator } from '../conditions'
import { evalCondition, evalMatchesOp, MAX_REGEX_INPUT_LENGTH, MAX_REGEX_LENGTH } from '../conditions.libs'

const req = {
  subject: { id: 'u1', roles: [], attributes: {} },
  resource: { type: 'post', attributes: {} },
  action: 'read',
  environment: {},
}

describe('evalMatchesOp throws IamError with the real field the first time', () => {
  it('IAM_CONDITION_PATTERN_REFUSED carries the caller-supplied field, not a placeholder', () => {
    try {
      evalMatchesOp('x'.repeat(1), 'a'.repeat(MAX_REGEX_LENGTH + 1), undefined, 'subject.name')
      expect.unreachable()
    } catch (err) {
      expect(err).toBeInstanceOf(IamError)
      expect((err as IamError<'IAM_CONDITION_PATTERN_REFUSED'>).meta.field).toBe('subject.name')
    }
  })

  it('IAM_CONDITION_REGEX_INPUT_TOO_LARGE carries the real field via evalCondition, no reconstruction needed', () => {
    const longFieldReq = { ...req, resource: { type: 'a'.repeat(MAX_REGEX_INPUT_LENGTH + 1), attributes: {} } }
    try {
      evalCondition(longFieldReq, {
        field: 'resource.type',
        operator: 'matches',
        value: '^a+$',
      })
      expect.unreachable()
    } catch (err) {
      expect(err).toBeInstanceOf(IamError)
      expect((err as IamError<'IAM_CONDITION_REGEX_INPUT_TOO_LARGE'>).code).toBe('IAM_CONDITION_REGEX_INPUT_TOO_LARGE')
      expect((err as IamError<'IAM_CONDITION_REGEX_INPUT_TOO_LARGE'>).meta.field).toBe('resource.type')
    }
  })
})

describe('evalCondition throws IAM_CONDITION_USER_SOURCED_PATTERN for a $-reference matches pattern', () => {
  it('refuses rather than compiles it', () => {
    expect(() => evalCondition(req, { field: 'resource.type', operator: 'matches', value: '$subject.id' })).toThrow(
      IamError,
    )
  })
})

describe('evalCondition throws IAM_CONDITION_OPERAND_TYPE for a wrong-typed operand', () => {
  it('a missing value on a non-valueless operator', () => {
    expect(() => evalCondition(req, { field: 'resource.type', operator: 'eq' } as never)).toThrow(IamError)
  })

  it('one object in the list, wherever it stands, since nothing equals it', () => {
    for (const value of [
      [{}, 'a', 'b'],
      ['a', {}, 'b'],
      ['a', 'b', {}],
    ]) {
      expect(() => evalCondition(req, { field: 'resource.type', operator: 'in', value } as never)).toThrow(
        'IAM_CONDITION_OPERAND_TYPE',
      )
    }
  })
})

/** `items` after a hole at index 0. */
function afterHole(...items: unknown[]): unknown[] {
  const list: unknown[] = []
  list.length = 1
  list.push(...items)
  return list
}

// The refusal said "expects a number operand, got number" for `NaN`, which names no problem, and "a array" for a list.
describe('a wrong-typed operand is refused with what is wrong with it', () => {
  it.each<[string, unknown, string]>([
    ['gt', Number.NaN, 'expects a finite number; the operand is NaN'],
    ['lte', Number.NEGATIVE_INFINITY, 'expects a finite number; the operand is -Infinity'],
    ['gt', '18', 'expects a finite number; the operand is a string'],
    [
      'in',
      [1, Number.NaN],
      'expects a list of strings, booleans, null or finite numbers; the operand holds NaN at index 1',
    ],
    [
      'in',
      afterHole('eng'),
      'expects a list of strings, booleans, null or finite numbers; the operand has a hole at index 0',
    ],
    [
      'nin',
      ['a', { id: 1 }],
      'expects a list of strings, booleans, null or finite numbers; the operand holds an object at index 1',
    ],
    ['subset_of', 'eng', 'expects a list of strings, booleans, null or finite numbers; the operand is a string'],
    ['eq', Number.POSITIVE_INFINITY, 'expects a string, a boolean, null or a finite number; the operand is Infinity'],
    ['contains', ['a'], 'expects a string, a boolean, null or a finite number; the operand is a list'],
    ['starts_with', 1, 'expects a string; the operand is a number'],
    ['before', true, 'expects a finite number or a date string; the operand is a boolean'],
    ['after', Number.NaN, 'expects a finite number or a date string; the operand is NaN'],
  ])('%s with %o', (operator, value, detail) => {
    try {
      evalCondition(req, { field: 'resource.type', operator, value } as never)
      expect.unreachable()
    } catch (err) {
      expect(metaOf(err as IamError<'IAM_CONDITION_OPERAND_TYPE'>, 'IAM_CONDITION_OPERAND_TYPE').detail).toBe(detail)
    }
  })
})

// SECURITY: a field that arrives as another type, such as a Postgres `numeric` read as text or a MySQL boolean read as
// `1`, answered `false`. On a deny rule that skips the deny while the allows still apply.
describe('evalCondition throws IAM_CONDITION_OPERAND_TYPE for a present field it cannot compare', () => {
  /** What the condition answers on a request whose `resource.attributes.f` is `field`, or the code it throws. */
  const answer = (operator: string, field: unknown, value?: unknown): boolean | string => {
    const request = { ...req, resource: { attributes: { f: field }, type: 'post' } }
    try {
      return evalCondition(request as never, { field: 'resource.attributes.f', operator, value } as never)
    } catch (err) {
      return err instanceof IamError ? err.code : 'not an IamError'
    }
  }

  it.each([
    ['gt', '5000', 1000],
    ['gte', true, 1],
    ['lt', [1], 2],
    ['lte', { amount: 1 }, 2],
    ['gt', 5n, 1],
    // `Number('abc')`: a deny on `amount gt 1000` read it as no amount.
    ['gt', Number.NaN, 1000],
    ['lte', Number.NaN, 0],
    ['starts_with', 42, 'a'],
    ['ends_with', ['a'], 'a'],
    ['matches', 42, '^4'],
    ['contains', 'admins,staff', 'admins'],
    ['not_contains', 'admins', 'staff'],
    ['subset_of', 'a', ['a']],
    ['superset_of', 'a', ['a']],
    ['in', { id: 'a' }, ['a']],
    ['nin', { id: 'a' }, ['a']],
    ['in', 5, ['5', '6']],
    ['nin', 5, [null, '5']],
    ['eq', 1, true],
    ['neq', 1, true],
    ['eq', '42', 42],
    ['neq', 42, '$subject.id'],
    ['eq', ['a'], 'a'],
    ['neq', { a: 1 }, 'a'],
    ['before', 'not a date', 1],
    ['after', true, 1],
    ['after', Number.NaN, 1],
    ['before', new Date(0), 1],
    // A list compares its elements, so they must share a type with what they are compared with: a Postgres `int[]` of
    // org ids against a `bigint` id, which arrives as text.
    ['contains', [1, 2], '1'],
    ['not_contains', [1, 2], '1'],
    ['in', [1, 2], ['1', '2']],
    ['nin', [5], ['5']],
    ['subset_of', [1], ['1']],
    ['superset_of', [1], ['1']],
  ])('%s on a field of %o', (operator, field, value) => {
    expect(answer(operator, field, value)).toBe('IAM_CONDITION_OPERAND_TYPE')
  })

  // SECURITY: an operand read from the request is held to the same rule. `deny if environment.now after
  // $resource.attributes.expiresAt` was skipped for a row whose `expiresAt` is `''`.
  it.each([
    ['after', 1, ''],
    ['before', 1, 'not a date'],
    ['after', 1, Number.POSITIVE_INFINITY],
    ['gt', 5000, Number.NaN],
    ['contains', ['1'], 1],
    ['in', 1, ['1']],
  ])('%s on an operand reference to %o', (operator, field, operand) => {
    const request = { ...req, resource: { attributes: { f: field, g: operand }, type: 'post' } }
    const cond = { field: 'resource.attributes.f', operator, value: '$resource.attributes.g' }
    expect(() => evalCondition(request as never, cond as never)).toThrow(
      expect.objectContaining({ code: 'IAM_CONDITION_OPERAND_TYPE' }),
    )
  })

  // Control: the refusal is for a field that is there and cannot be compared, nothing else.
  it('answers as before for an absent field', () => {
    for (const field of [null, undefined]) {
      expect(answer('gt', field, 1)).toBe(false)
      expect(answer('eq', field, true)).toBe(false)
      expect(answer('neq', field, true)).toBe(true)
      expect(answer('nin', field, ['a'])).toBe(true)
      expect(answer('not_contains', field, 'a')).toBe(true)
      expect(answer('before', field, 1)).toBe(false)
    }
  })

  it('answers as before for a field it can compare', () => {
    expect(answer('gt', 5000, 1000)).toBe(true)
    expect(answer('eq', true, true)).toBe(true)
    expect(answer('neq', 'u2', '$subject.id')).toBe(true)
    expect(answer('in', 5, ['5', 5])).toBe(true)
    expect(answer('in', 'c', ['a', 'b'])).toBe(false)
    expect(answer('in', 'a', [])).toBe(false)
    expect(answer('in', 'a', [null])).toBe(false)
    expect(answer('in', ['a', 1], ['b'])).toBe(false)
    expect(answer('contains', ['a', 1], 'a')).toBe(true)
    expect(answer('contains', [], 'a')).toBe(false)
    expect(answer('not_contains', [null], 'a')).toBe(true)
    expect(answer('subset_of', [], ['a'])).toBe(true)
    expect(answer('superset_of', [1], [])).toBe(true)
    expect(answer('matches', 'abc', '^a')).toBe(true)
    expect(answer('after', '2026-01-01T00:00:00Z', 0)).toBe(true)
    expect(answer('before', 0, 1)).toBe(true)
    const request = { ...req, resource: { attributes: { f: '2030-01-01', g: '2026-01-01' }, type: 'post' } }
    expect(
      evalCondition(request as never, {
        field: 'resource.attributes.f',
        operator: 'after',
        value: '$resource.attributes.g',
      }),
    ).toBe(true)
  })

  // SECURITY: a Date, a bigint or a nested object read as a missing field, so `deletedAt not_exists` allowed a deleted
  // row and an `exists` deny was skipped. ORMs hand timestamps over as Dates.
  it('sees a field outside the attribute contract as there, and refuses to compare it', () => {
    for (const field of [new Date(0), 5n, { a: { b: 1 } }, [{ id: 1 }]]) {
      expect(answer('exists', field), String(field)).toBe(true)
      expect(answer('not_exists', field), String(field)).toBe(false)
      expect(answer('eq', field, null), String(field)).toBe(false)
      expect(answer('neq', field, null), String(field)).toBe(true)
      expect(answer('eq', field, 'a'), String(field)).toBe('IAM_CONDITION_OPERAND_TYPE')
      expect(answer('in', field, ['a']), String(field)).toBe('IAM_CONDITION_OPERAND_TYPE')
      expect(answer('contains', field, 'a'), String(field)).toBe('IAM_CONDITION_OPERAND_TYPE')
    }
  })

  // `eq null` and `neq null` test whether the field is there, whatever it holds.
  it('reads any field against a literal null', () => {
    expect(answer('eq', { a: 1 }, null)).toBe(false)
    expect(answer('neq', ['a'], null)).toBe(true)
    expect(answer('eq', 5, null)).toBe(false)
  })
})

describe('evalConditionGroup throws IAM_CONDITION_GROUP_INVALID', () => {
  it('too deep', () => {
    let group: unknown = { all: [] }
    for (let i = 0; i < 12; i++) group = { all: [group] }
    expect(() => evalConditionGroup(req, group as never)).toThrow(IamError)
  })

  it('no recognised key', () => {
    expect(() => evalConditionGroup(req, { nonsense: true } as never)).toThrow(IamError)
  })
})

describe('conditions.ts throws for a group whose key is not an array, and for an unowned operator', () => {
  it('IAM_CONDITION_ITEMS_NOT_ARRAY', () => {
    expect(() => evalConditionGroup(req, { all: 'not-an-array' } as never)).toThrow(IamError)
  })

  it('IAM_CONDITION_OPERATOR_UNKNOWN from evaluateOperator, with no field (it has none to report)', () => {
    try {
      evaluateOperator('nonsense' as never, 'a', 'b')
      expect.unreachable()
    } catch (err) {
      const meta = metaOf(err as IamError<'IAM_CONDITION_OPERATOR_UNKNOWN'>, 'IAM_CONDITION_OPERATOR_UNKNOWN')
      expect(meta).toEqual({ operator: 'nonsense' })
    }
  })

  it('evalCondition throws the same IAM_CONDITION_OPERATOR_UNKNOWN, with the field it does have', () => {
    try {
      evalCondition(req, { field: 'resource.type', operator: 'nonsense', value: 'x' } as never)
      expect.unreachable()
    } catch (err) {
      const meta = metaOf(err as IamError<'IAM_CONDITION_OPERATOR_UNKNOWN'>, 'IAM_CONDITION_OPERATOR_UNKNOWN')
      expect(meta).toEqual({ operator: 'nonsense', field: 'resource.type' })
    }
  })
})
