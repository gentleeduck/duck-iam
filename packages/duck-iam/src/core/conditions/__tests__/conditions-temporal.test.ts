import { describe, expect, it } from 'vitest'
import { type IamError, metaOf } from '../../errors'
import { evaluate } from '../../evaluate/evaluate'
import type { IamRequest } from '../../types'
import { evalConditionGroup } from '../conditions'

// Fixed clock for deterministic temporal assertions.
const NOW = Date.parse('2026-07-04T00:00:00.000Z')
const FUTURE_MS = NOW + 60_000
const PAST_MS = NOW - 60_000
const FUTURE_ISO = new Date(FUTURE_MS).toISOString()
const PAST_ISO = new Date(PAST_MS).toISOString()

function makeReq(timedOutUntil: unknown): IamRequest.IAccessRequest {
  return {
    subject: {
      id: 'user-1',
      roles: ['member'],
      attributes: { timedOutUntil: timedOutUntil as never },
    },
    action: 'sendMessages',
    resource: { type: 'message', id: 'm-1', attributes: {} },
    environment: { now: NOW },
  }
}

const after = {
  all: [{ field: 'subject.attributes.timedOutUntil', operator: 'after' as const, value: '$environment.now' }],
}
const before = {
  all: [{ field: 'subject.attributes.timedOutUntil', operator: 'before' as const, value: '$environment.now' }],
}

describe('temporal operators: after / before', () => {
  it.each(['after', 'before'] as const)(
    '%s refuses an operand that is no point in time, and says what it takes',
    (operator) => {
      const field = 'subject.attributes.timedOutUntil'
      for (const value of [true, ['2026-07-04']]) {
        const run = () => evalConditionGroup(makeReq(NOW), { all: [{ field, operator, value }] })
        expect(run).toThrow('IAM_CONDITION_OPERAND_TYPE')
        try {
          run()
        } catch (err) {
          expect(metaOf(err as IamError<'IAM_CONDITION_OPERAND_TYPE'>, 'IAM_CONDITION_OPERAND_TYPE')).toEqual({
            detail: `expects a finite number or a date string; the operand is ${Array.isArray(value) ? 'a list' : 'a boolean'}`,
            field,
            operator,
          })
        }
      }
    },
  )

  it('after fires while an epoch-ms timestamp is still in the future', () => {
    expect(evalConditionGroup(makeReq(FUTURE_MS), after)).toBe(true)
  })

  it('after does not fire once an epoch-ms timestamp is in the past', () => {
    expect(evalConditionGroup(makeReq(PAST_MS), after)).toBe(false)
  })

  it('after coerces ISO-8601 strings on both sides', () => {
    expect(evalConditionGroup(makeReq(FUTURE_ISO), after)).toBe(true)
    expect(evalConditionGroup(makeReq(PAST_ISO), after)).toBe(false)
  })

  it('before mirrors after', () => {
    expect(evalConditionGroup(makeReq(PAST_MS), before)).toBe(true)
    expect(evalConditionGroup(makeReq(FUTURE_MS), before)).toBe(false)
    expect(evalConditionGroup(makeReq(PAST_ISO), before)).toBe(true)
  })

  it('fails closed on a missing timestamp (NaN coercion -> false)', () => {
    expect(evalConditionGroup(makeReq(undefined), after)).toBe(false)
    expect(evalConditionGroup(makeReq(null), after)).toBe(false)
    expect(evalConditionGroup(makeReq(undefined), before)).toBe(false)
  })

  // SECURITY: `false` here retired a deny rule, as `deny when expiresAt before now` with an unreadable `expiresAt`.
  it('refuses a field that is not a date, rather than answering false', () => {
    expect(() => evalConditionGroup(makeReq('not-a-date'), after)).toThrow('IAM_CONDITION_OPERAND_TYPE')
    expect(() => evalConditionGroup(makeReq(true), after)).toThrow('IAM_CONDITION_OPERAND_TYPE')
  })

  it('refuses an infinite field (a NaN-only guard would let these through)', () => {
    expect(() => evalConditionGroup(makeReq(Number.POSITIVE_INFINITY), after)).toThrow('IAM_CONDITION_OPERAND_TYPE')
    expect(() => evalConditionGroup(makeReq(Number.NEGATIVE_INFINITY), before)).toThrow('IAM_CONDITION_OPERAND_TYPE')
  })

  it('refuses a field that is a list, an object or a Date', () => {
    expect(() => evalConditionGroup(makeReq([FUTURE_MS]), after)).toThrow('IAM_CONDITION_OPERAND_TYPE')
    expect(() => evalConditionGroup(makeReq({ at: FUTURE_MS }), after)).toThrow('IAM_CONDITION_OPERAND_TYPE')
    try {
      evalConditionGroup(makeReq(new Date(FUTURE_MS)), after)
      expect.unreachable()
    } catch (err) {
      expect(metaOf(err as IamError<'IAM_CONDITION_OPERAND_TYPE'>, 'IAM_CONDITION_OPERAND_TYPE').detail).toContain(
        'getTime() or toISOString()',
      )
    }
  })
})

/** The detail `run` throws with, or `'no throw'` and what it answered. */
function detailOf(run: () => unknown): string {
  try {
    return `no throw: ${String(run())}`
  } catch (err) {
    return metaOf(err as IamError<'IAM_CONDITION_OPERAND_TYPE'>, 'IAM_CONDITION_OPERAND_TYPE').detail
  }
}

// SECURITY: `Date.parse` reads a date and time with no offset in the zone of the server, so a deny on
// `embargoUntil after now` fired up to fourteen hours early or late, by where it ran. It also reads text that is no
// date as one: `'1'` as 2001, `'2027-02-30'` as 2 March, and V8 and JavaScriptCore read some forms differently. Only
// the forms the docs name are read now, the same on every runtime, and anything else is refused.
describe('before and after read only a date, or a date and time with an offset', () => {
  const field = 'subject.attributes.timedOutUntil'
  const fieldSide = (text: unknown) => () => evalConditionGroup(makeReq(text), after)
  const literal = (text: string) => () =>
    evalConditionGroup(makeReq(NOW), { all: [{ field, operator: 'after', value: text }] })

  it.each(['2026-07-04T10:00:00', '2026-07-04T10:00', '2026-07-04 10:00:00', '2026-07-04T10:00:00.250'])(
    'refuses %s, a date and time with no offset, on either side',
    (text) => {
      expect(detailOf(fieldSide(text))).toMatch(/^the field is a date and time with no offset.*add Z or an offset/)
      expect(detailOf(literal(text))).toMatch(/the operand is a date and time with no offset/)
    },
  )

  it.each([
    '1',
    '2027',
    '2027-07',
    '2027-005',
    '2027-02-30',
    '2023-02-29',
    '2026-13-01',
    '2026-07-04T25:00:00Z',
    '2026-07-04T10:60:00Z',
    '2026-07-04T24:00:00Z',
    '2026-07-04T10:00:00+24:00',
    'July 4, 2026',
    'Sat, 04 Jul 2026 00:00:00 GMT',
    '2026-07-04T10:00:00.000+0200 (CEST)',
    ' 2026-07-04',
  ])('refuses %s, which is not a date in a form it reads, on either side', (text) => {
    expect(detailOf(fieldSide(text))).toMatch(/^the field is text that is not a date; write YYYY-MM-DD/)
    expect(detailOf(literal(text))).toMatch(/the operand is text that is not a date/)
  })

  it.each([
    ['2026-07-04', Date.UTC(2026, 6, 4)],
    ['2024-02-29', Date.UTC(2024, 1, 29)],
    ['2026-07-04T10:00Z', Date.UTC(2026, 6, 4, 10)],
    ['2026-07-04T10:00:00Z', Date.UTC(2026, 6, 4, 10)],
    ['2026-07-04T10:00:00.123Z', Date.UTC(2026, 6, 4, 10, 0, 0, 123)],
    ['2026-07-04T10:00:00.123456+02:00', Date.UTC(2026, 6, 4, 8, 0, 0, 123)],
    ['2026-07-04 10:00:00+00', Date.UTC(2026, 6, 4, 10)],
    ['2026-07-04T10:00:00-0530', Date.UTC(2026, 6, 4, 15, 30)],
    ['2026-07-04T23:59:59.999-12:00', Date.UTC(2026, 6, 5, 11, 59, 59, 999)],
  ])('reads %s on either side as the instant it names', (text, epoch) => {
    const at = (field: unknown, now: number) =>
      evalConditionGroup(
        { ...makeReq(field), environment: { now } },
        { all: [{ field: 'subject.attributes.timedOutUntil', operator: 'after', value: '$environment.now' }] },
      )
    expect([at(text, epoch - 1), at(text, epoch)]).toEqual([true, false])
    const lit = (now: number) =>
      evalConditionGroup(
        { ...makeReq(now), environment: { now } },
        { all: [{ field: 'subject.attributes.timedOutUntil', operator: 'before', value: text }] },
      )
    expect([lit(epoch - 1), lit(epoch)]).toEqual([true, false])
  })

  it('refuses such text from a $ reference too', () => {
    const req = { ...makeReq(NOW), resource: { attributes: { until: '2026-07-04T10:00:00' }, id: 'm', type: 'm' } }
    const run = () =>
      evalConditionGroup(req, { all: [{ field, operator: 'before', value: '$resource.attributes.until' }] })
    expect(detailOf(run)).toMatch(/resource\.attributes\.until" is a date and time with no offset/)
  })

  it('a deny on such a field denies, whatever the time zone of the server', () => {
    const embargo = (until: string) =>
      evaluate(
        [
          {
            algorithm: 'deny-overrides',
            id: 'embargo',
            name: 'embargo',
            rules: [
              {
                actions: ['read'],
                conditions: { all: [] },
                effect: 'allow',
                id: 'open',
                priority: 0,
                resources: ['*'],
              },
              {
                actions: ['read'],
                conditions: {
                  all: [{ field: 'resource.attributes.until', operator: 'after', value: '$environment.now' }],
                },
                effect: 'deny',
                id: 'embargoed',
                priority: 0,
                resources: ['*'],
              },
            ],
          },
        ],
        {
          action: 'read',
          environment: { now: Date.UTC(2026, 6, 4, 9) },
          resource: { attributes: { until }, id: 'r', type: 'report' },
          subject: { attributes: {}, id: 'u', roles: [] },
        },
        'deny',
        'and',
      ).allowed
    const zone = process.env.TZ
    try {
      // Ten o'clock with no offset is past nine UTC east of UTC-1, and before it in Honolulu.
      const answers = ['Pacific/Honolulu', 'UTC', 'Asia/Tokyo'].map((tz) => {
        process.env.TZ = tz
        return embargo('2026-07-04T10:00:00')
      })
      expect(answers).toEqual([false, false, false])
    } finally {
      if (zone === undefined) delete process.env.TZ
      else process.env.TZ = zone
    }
    // CONTROL: with an offset the deny decides by the instant, wherever it runs.
    expect([embargo('2026-07-04T10:00:00Z'), embargo('2026-07-04T08:00:00Z')]).toEqual([false, true])
  })
})

// SECURITY: the condition helpers are public, and an app's pipeline can decide with them. They read the request as it
// was handed over, so one with no `now`, or `now: null`, made a deny on `environment.now after ...` read nothing and
// skip: an expired share link opened. The engine and `iamEvaluate` default the clock, and refuse a bag they cannot read.
describe('iamEvalCondition and iamEvalConditionGroup read the request as the engine does', async () => {
  const { iamEvalCondition, iamEvalConditionGroup } = await import('../index')
  const expired = Date.now() - 60_000
  const requestWith = (environment: unknown): IamRequest.IAccessRequest => {
    const request: Record<string, unknown> = {
      action: 'read',
      resource: { attributes: { expiresAt: expired }, id: 'd1', type: 'doc' },
      subject: { attributes: {}, id: 'u1', roles: ['viewer'] },
    }
    if (environment !== undefined) request.environment = environment
    return request as unknown as IamRequest.IAccessRequest
  }
  const leaves = [
    { field: 'environment.now', operator: 'after', value: '$resource.attributes.expiresAt' },
    { field: 'environment.now', operator: 'before', value: '2999-01-01T00:00:00Z' },
    { field: 'resource.attributes.expiresAt', operator: 'before', value: '$environment.now' },
  ] as const

  it.each([
    ['no environment', undefined],
    ['an empty environment', {}],
    ['now: null', { now: null }],
    ['now: undefined', { now: undefined }],
  ])('with %s, a deny on the clock holds', (_label, environment) => {
    for (const leaf of leaves) {
      expect(iamEvalCondition(requestWith(environment), leaf), leaf.field).toBe(true)
      expect(iamEvalConditionGroup(requestWith(environment), { all: [leaf] }), leaf.field).toBe(true)
    }
  })

  it('CONTROL: a pinned now is kept', () => {
    const leaf = leaves[0]
    expect(iamEvalCondition(requestWith({ now: expired - 1 }), leaf)).toBe(false)
    expect(iamEvalConditionGroup(requestWith({ now: expired - 1 }), { all: [leaf] })).toBe(false)
  })

  it('refuses a bag the engine refuses', () => {
    const request = { ...requestWith({}), resource: { attributes: [true], id: 'd1', type: 'doc' } }
    const leaf = { field: 'resource.attributes.locked', operator: 'eq', value: true } as const
    expect(() => iamEvalCondition(request as never, leaf)).toThrow('IAM_VALIDATION_FAILED')
    expect(() => iamEvalConditionGroup(request as never, { all: [leaf] })).toThrow('IAM_VALIDATION_FAILED')
  })
})
