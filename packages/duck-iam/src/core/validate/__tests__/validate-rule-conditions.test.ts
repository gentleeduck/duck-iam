import { describe, expect, it } from 'vitest'
import { isReadableWhenStored, validateRuleShape } from '../validate.libs'
import type { IamValidate } from '../validate.types'

function issuesFor(rule: unknown): IamValidate.IIssue[] {
  const issues: IamValidate.IIssue[] = []
  validateRuleShape(rule, 'rules[0]', issues)
  return issues
}

const base = {
  id: 'r1',
  effect: 'deny',
  priority: 10,
  actions: ['read'],
  resources: ['post'],
}

describe('validateRuleShape - conditions', () => {
  it('rejects a rule with no "conditions" key', () => {
    const errors = issuesFor(base).filter((i) => i.type === 'error')
    expect(errors.map((e) => e.path)).toContain('rules[0].conditions')
  })

  it('rejects a non-object "conditions"', () => {
    for (const bad of [null, 'all', 42, []]) {
      const errors = issuesFor({ ...base, conditions: bad }).filter((i) => i.type === 'error')
      expect(
        errors.map((e) => e.path),
        `conditions=${JSON.stringify(bad)}`,
      ).toContain('rules[0].conditions')
    }
  })

  it('rejects it on a rule that allows everything too, which is also read for its breadth', () => {
    const broad = { ...base, actions: ['*'], effect: 'allow', resources: ['*'] }
    for (const bad of [null, 42]) {
      const issues = issuesFor({ ...broad, conditions: bad })
      expect(issues.filter((i) => i.type === 'error').map((i) => i.path)).toEqual(['rules[0].conditions'])
      expect(issues.map((i) => i.code)).toContain('BROAD_ALLOW')
    }
  })

  it('accepts the builder default `{ all: [] }`', () => {
    const errors = issuesFor({ ...base, conditions: { all: [] } }).filter((i) => i.type === 'error')
    expect(errors).toEqual([])
  })

  it('rejects an empty object - the schema requires one of all/any/none', () => {
    const errors = issuesFor({ ...base, conditions: {} }).filter((i) => i.type === 'error')
    expect(errors.map((e) => e.code)).toContain('INVALID_CONDITION')
  })
})

// A pattern that does not compile was refused as catastrophic, and read from a stored row, when it held a misread
// modifier group too.
describe('a pattern that does not compile and holds a misread modifier group', () => {
  /** Whether this runtime's `RegExp` reads a modifier group such as `(?i:x)`. Node 22, which CI runs, refuses one. */
  const READS_MODIFIERS = ((): boolean => {
    const group = '(?i:x)'
    try {
      return new RegExp(group).test('X')
    } catch {
      return false
    }
  })()

  it('is ERR_REGEX_INVALID, which a stored row is not read with', () => {
    const issues: IamValidate.IIssue[] = []
    validateRuleShape(
      {
        actions: ['read'],
        conditions: { all: [{ field: 'environment.userAgent', operator: 'matches', value: '^(?i:a|b)[' }] },
        effect: 'deny',
        id: 'r',
        priority: 1,
        resources: ['post'],
      },
      'rule',
      issues,
    )
    expect(issues.map((issue) => issue.code)).toEqual(['ERR_REGEX_INVALID'])
    expect(issues.every(isReadableWhenStored)).toBe(false)
  })

  // Where RegExp reads no modifier group, this one does not compile either, and is the refusal above.
  it.runIf(READS_MODIFIERS)('that compiles is still the misread modifier refusal, read from a stored row', () => {
    const issues: IamValidate.IIssue[] = []
    validateRuleShape(
      {
        actions: ['read'],
        conditions: { all: [{ field: 'environment.userAgent', operator: 'matches', value: '^(?i:a|b)$' }] },
        effect: 'deny',
        id: 'r',
        priority: 1,
        resources: ['post'],
      },
      'rule',
      issues,
    )
    expect(issues.map((issue) => issue.code)).toEqual(['ERR_REGEX_CATASTROPHIC'])
    expect(issues.every(isReadableWhenStored)).toBe(true)
  })
})
