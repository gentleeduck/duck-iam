import { describe, expect, it } from 'vitest'
import { hasIamErrorCode } from '../../core/errors'
import { IAM_PG_GRANT_KEY_BYTES, iamAssertPgGrantKeyFits } from '../store-limits'

// Each part of a grant passed its own column's check, and Postgres refused the three together in the unique index on
// (subject, role, scope) with a raw 54000 a caller cannot tell from an outage. Drizzle checked the sum; Prisma did not.
describe('iamAssertPgGrantKeyFits', () => {
  const refusal = (subjectId: string, roleId: string, scope?: string) => {
    try {
      iamAssertPgGrantKeyFits(subjectId, roleId, scope)
      return undefined
    } catch (err) {
      return hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : err
    }
  }

  it('is the 2,704 bytes of an entry less its header and three columns of overhead', () => {
    expect(IAM_PG_GRANT_KEY_BYTES).toBe(2704 - 16 - 7 * 3)
  })

  it('takes a key of exactly the budget, and refuses one byte more', () => {
    const subject = 's'.repeat(IAM_PG_GRANT_KEY_BYTES - 2)
    expect(refusal(subject, 'r', 'x')).toBeUndefined()
    expect(refusal(subject, 'r', 'xy')).toEqual({
      length: IAM_PG_GRANT_KEY_BYTES + 1,
      name: 'subjectId, roleId, scope',
      reason: 'too-long',
    })
  })

  it('counts UTF-8 bytes: three parts each under a column limit can be over together', () => {
    const cjk = '\u4e2d'.repeat(300)
    expect(refusal(cjk, cjk, cjk)).toMatchObject({ length: 2700, reason: 'too-long' })
    expect(refusal(cjk, cjk)).toBeUndefined()
  })

  it('counts a lone surrogate as the three bytes of U+FFFD, and a pair as four', () => {
    const lone = '\ud800'.repeat(889)
    expect(refusal(lone, '')).toBeUndefined()
    expect(refusal(`${lone}\ud800`, '')).toMatchObject({ length: 2670 })
    expect(refusal('\ud83d\ude00'.repeat(666), 'abc')).toBeUndefined()
    expect(refusal('\ud83d\ude00'.repeat(666), 'abcd')).toMatchObject({ length: 2668 })
  })
})
