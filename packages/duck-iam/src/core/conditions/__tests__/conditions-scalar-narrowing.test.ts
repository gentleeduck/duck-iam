import { describe, expect, it } from 'vitest'
import { evaluate } from '../../evaluate/evaluate'
import type { AccessControl, IamPrimitives, IamRequest } from '../../types'
import { evalCondition, ops } from '../conditions.libs'

const asAV = (v: unknown): IamPrimitives.AttributeValue => v as IamPrimitives.AttributeValue

describe('condition ops Scalar narrowing', () => {
  describe('in', () => {
    it('returns false when field is a non-Scalar object and value is a Scalar array', () => {
      expect(ops.in({ tier: 'gold' }, ['gold', 'silver'])).toBe(false)
    })

    it('returns false when value is not an array', () => {
      expect(ops.in('gold', 'gold,silver')).toBe(false)
    })

    it('matches array-field if any element is a Scalar in value', () => {
      expect(ops.in(asAV(['gold', { x: 1 }]), ['gold', 'silver'])).toBe(true)
    })

    it('returns true for scalar field present in value', () => {
      expect(ops.in('gold', ['gold', 'silver'])).toBe(true)
    })

    it('returns false for object field not in value (no SameValueZero false-positive)', () => {
      expect(ops.in({ a: 1 }, asAV([{ a: 1 }]))).toBe(false)
    })
  })

  describe('nin', () => {
    it('returns true when field is a non-Scalar object (never in a scalar list)', () => {
      expect(ops.nin({ tier: 'gold' }, ['gold', 'silver'])).toBe(true)
    })

    it('returns true when value is not an array', () => {
      expect(ops.nin('gold', 'gold,silver')).toBe(true)
    })

    it('returns true when array-field has only non-Scalars', () => {
      expect(ops.nin(asAV([{ x: 1 }, { y: 2 }]), ['gold'])).toBe(true)
    })
  })

  describe('contains', () => {
    it('returns false when value is non-Scalar and field is an array', () => {
      expect(ops.contains(['gold', 'silver'], { tier: 'gold' })).toBe(false)
    })

    it('returns true when value is a Scalar present in array-field', () => {
      expect(ops.contains(['gold', 'silver'], 'gold')).toBe(true)
    })

    it('returns false when value is a Scalar but field is non-string non-array', () => {
      expect(ops.contains(42, 'gold')).toBe(false)
    })

    it('does not substring-match when both sides are strings', () => {
      expect(ops.contains('gold-medal', 'gold')).toBe(false)
    })
  })

  describe('not_contains', () => {
    it('returns true when value is non-Scalar (never in any array)', () => {
      expect(ops.not_contains(['gold'], { tier: 'gold' })).toBe(true)
    })

    it('returns false when value is a Scalar present in array-field', () => {
      expect(ops.not_contains(['gold', 'silver'], 'gold')).toBe(false)
    })

    // SECURITY: a present non-array field fails the guard, or the `contains` type confusion bypasses this in reverse.
    it('returns false for a present non-array field', () => {
      expect(ops.not_contains(42, 'gold')).toBe(false)
      expect(ops.not_contains('gold-medal', 'gold')).toBe(false)
    })

    // `resolve()` maps a missing attribute to `null`; `undefined` is outside
    // `AttributeValue`, so the operator's `undefined` arm is belt-and-braces.
    it('returns true for an absent field', () => {
      expect(ops.not_contains(null, 'gold')).toBe(true)
    })
  })
})

// SECURITY: `NaN` equals nothing, so `eq`, `in`, `contains` and the set operators answered as if it were any other
// number that is not in the list. An app's own weekday helper gives `NaN` for an Invalid Date, so a deny on
// `environment.dayOfWeek in [0, 6]` was skipped on any day for it, though the comparing operators refused it.
describe('a NaN in the field is refused by every operator that compares it', () => {
  const requestWith = (dayOfWeek: unknown): IamRequest.IAccessRequest => ({
    action: 'read',
    environment: { dayOfWeek } as IamRequest.IAccessRequest['environment'],
    resource: { attributes: {}, type: 'report' },
    subject: { attributes: {}, id: 'u', roles: [] },
  })
  const leaf = (operator: AccessControl.Operator, value: unknown): AccessControl.ICondition =>
    ({ field: 'environment.dayOfWeek', operator, value }) as AccessControl.ICondition

  it.each([
    ['eq', 6],
    ['neq', 6],
    ['in', [0, 6]],
    ['nin', [0, 6]],
  ] as const)('%s, on a field that is NaN', (operator, value) => {
    expect(() => evalCondition(requestWith(Number.NaN), leaf(operator, value))).toThrow('IAM_CONDITION_OPERAND_TYPE')
  })

  it.each([
    ['in', [0, 6]],
    ['nin', [0, 6]],
    ['contains', 6],
    ['not_contains', 6],
    ['subset_of', [0, 6]],
    ['superset_of', [0, 6]],
  ] as const)('%s, on a list field that holds NaN', (operator, value) => {
    expect(() => evalCondition(requestWith([1, Number.NaN]), leaf(operator, value))).toThrow(
      'IAM_CONDITION_OPERAND_TYPE',
    )
  })

  it('the weekend deny denies on a NaN day', () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'hours',
      name: 'hours',
      rules: [
        { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['report'] },
        {
          actions: ['read'],
          conditions: { all: [leaf('in', [0, 6])] },
          effect: 'deny',
          id: 'weekend',
          priority: 0,
          resources: ['report'],
        },
      ],
    }
    expect(evaluate([policy], requestWith(Number.NaN), 'deny').allowed).toBe(false)
    // CONTROL: a weekday is let in, and a weekend day is not.
    expect(evaluate([policy], requestWith(3), 'deny').allowed).toBe(true)
    expect(evaluate([policy], requestWith(6), 'deny').allowed).toBe(false)
  })

  it('CONTROL: a number that is not NaN still compares', () => {
    expect(evalCondition(requestWith(6), leaf('eq', 6))).toBe(true)
    expect(evalCondition(requestWith(3), leaf('in', [0, 6]))).toBe(false)
    expect(evalCondition(requestWith([1, 6]), leaf('contains', 6))).toBe(true)
    expect(evalCondition(requestWith([0, 6]), leaf('subset_of', [0, 6]))).toBe(true)
    expect(evalCondition(requestWith(Number.POSITIVE_INFINITY), leaf('neq', 6))).toBe(true)
  })
})
