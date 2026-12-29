import { describe, expect, it, vi } from 'vitest'
import type { AccessControl } from '../../types'
import { parsePolicyRow, validatePolicy } from '../validate'

// The screen is counted where the validator imports it.
const screened = vi.hoisted(() => ({ patterns: [] as string[] }))
vi.mock('../../conditions/conditions.libs', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../conditions/conditions.libs')>()
  return {
    ...original,
    detectCatastrophicRegex: (pattern: string) => {
      screened.patterns.push(pattern)
      return original.detectCatastrophicRegex(pattern)
    },
  }
})

const policyOf = (...patterns: string[]): AccessControl.IPolicy => ({
  algorithm: 'deny-overrides',
  id: 'p',
  name: 'p',
  rules: [
    {
      actions: ['read'],
      conditions: {
        any: patterns.map((value) => ({ field: 'environment.userAgent', operator: 'matches' as const, value })),
      },
      effect: 'deny',
      id: 'r',
      priority: 1,
      resources: ['post'],
    },
  ],
})

// An adapter that parses its rows runs the validator on every read, so each read of a policy screened every pattern
// it holds again, about a second for 1,300.
describe('the validator screens each distinct pattern once', () => {
  it('across reads of the same row, and across policies that share a pattern', () => {
    screened.patterns.length = 0
    const row = policyOf('^curl', '^wget', '(a+)+$')
    for (let read = 0; read < 3; read++) expect(parsePolicyRow(row)).toBeNull()
    expect(validatePolicy(policyOf('^curl', '^httpie')).valid).toBe(true)
    expect(screened.patterns.sort()).toEqual(['(a+)+$', '^curl', '^httpie', '^wget'])
  })

  it('answers the same for a pattern it remembers', () => {
    const first = validatePolicy(policyOf('(b+)+$')).issues
    const again = validatePolicy(policyOf('(b+)+$')).issues
    expect(again).toEqual(first)
    expect(first.map((issue) => issue.code)).toEqual(['ERR_REGEX_CATASTROPHIC'])
  })
})
