// `environment.ip` arrives in one spelling, so a condition written in another never matches it: a deny on
// '::ffff:10.0.0.5' that matched the address a dual-stack listener reported stops firing once the request carries
// '10.0.0.5'. The validator warns for such an operand, and names the spelling to write.
import { describe, expect, it } from 'vitest'
import { definePolicy } from '../../builder'
import { createIam } from '../../config'
import { parsePolicyRow, validatePolicy } from '../validate'

function denyOn(condition: unknown): unknown {
  return {
    algorithm: 'deny-overrides',
    id: 'p',
    name: 'p',
    rules: [
      {
        actions: ['*'],
        conditions: { all: [condition] },
        effect: 'deny',
        id: 'block',
        priority: 1,
        resources: ['*'],
      },
    ],
  }
}

function ipWarnings(condition: unknown) {
  return validatePolicy(denyOn(condition)).issues.filter(
    (issue) => issue.type === 'warning' && issue.message.includes('environment.ip'),
  )
}

describe('a condition on environment.ip written in another spelling', () => {
  it.each([
    ['eq', '::ffff:10.0.0.5', '10.0.0.5'],
    ['neq', '::FFFF:10.0.0.5', '10.0.0.5'],
    ['eq', '10.0.0.5:443', '10.0.0.5'],
    ['eq', '[2001:db8::1]', '2001:db8::1'],
    ['eq', '[2001:db8::1]:443', '2001:db8::1'],
    ['eq', '2001:DB8::1', '2001:db8::1'],
    ['eq', '2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::1'],
  ])('%s %j warns, naming %j', (operator, value, canonical) => {
    const [warning, ...rest] = ipWarnings({ field: 'environment.ip', operator, value })
    expect(rest).toEqual([])
    expect(warning).toEqual(
      expect.objectContaining({
        code: 'UNRESOLVABLE_VALUE',
        path: 'rules[0].conditions.all[0].value',
        type: 'warning',
      }),
    )
    expect(warning?.message).toContain(`"${canonical}"`)
  })

  // One warning a list, at its first such entry, with a count of the rest: a list may be long, and is untrusted.
  it.each(['in', 'nin'])('%s warns at the first entry in another spelling, and counts the rest', (operator) => {
    const warnings = ipWarnings({
      field: 'environment.ip',
      operator,
      value: ['10.0.0.1', '::ffff:10.0.0.5', '2001:db8::1', '2001:DB8::2', '[::1]'],
    })
    expect(warnings.map((w) => w.path)).toEqual(['rules[0].conditions.all[0].value[1]'])
    expect(warnings[0]?.message).toContain('"10.0.0.5"')
    expect(warnings[0]?.message).toContain('and 2 more entries')
    expect(
      ipWarnings({ field: 'environment.ip', operator, value: ['10.0.0.1', '2001:DB8::2'] })[0]?.message,
    ).not.toContain('more')
  })

  it('warns for a value that names no address, which the request never carries', () => {
    const [warning] = ipWarnings({ field: 'environment.ip', operator: 'eq', value: 'unknown' })
    expect(warning?.message).toContain('names no address')
  })

  it.each([
    ['starts_with', '::ffff:10.'],
    ['starts_with', '2001:DB8:'],
    ['starts_with', '10.0.0.5:'],
    ['starts_with', '[2001:db8:'],
    ['starts_with', '2001:0db8:'],
    ['ends_with', '::FFFF:10.0.0.5'],
    ['contains', ']:443'],
  ])('%s %j warns', (operator, value) => {
    expect(ipWarnings({ field: 'environment.ip', operator, value })).toHaveLength(1)
  })

  it.each([
    ['an IPv4-mapped prefix', '^::ffff:10\\.0\\.0\\.'],
    ['an IPv4-mapped prefix in capitals', '^::FFFF:10\\.'],
    ['a bracket', '^\\[2001:db8::1\\]'],
    ['a port', '^10\\.0\\.0\\.5:\\d+$'],
    ['IPv6 in capitals', '^2001:DB8:'],
    ['a port behind a group', '^(?:10\\.0\\.0\\.5):443$'],
  ])('a matches pattern with %s warns', (_label, value) => {
    expect(ipWarnings({ field: 'environment.ip', operator: 'matches', value })).toHaveLength(1)
  })

  // A warning, not an error: a stored row must still load, and the deny it holds still counts for every other address.
  it('leaves the policy valid, so a stored row still loads and the builder still builds', () => {
    const policy = denyOn({ field: 'environment.ip', operator: 'in', value: ['::ffff:10.0.0.5'] })
    expect(validatePolicy(policy).valid).toBe(true)
    expect(parsePolicyRow(policy)).not.toBeNull()
    expect(() =>
      definePolicy('p')
        .algorithm('deny-overrides')
        .rule('block', (r) =>
          r
            .deny()
            .on('*')
            .of('*')
            .when((w) => w.env('ip', 'eq', '::ffff:10.0.0.5')),
        )
        .build(),
    ).not.toThrow()
  })

  it("reaches createIam's validatePolicy", () => {
    const access = createIam({ actions: ['read'], resources: ['post'] })
    const result = access.validatePolicy(denyOn({ field: 'environment.ip', operator: 'eq', value: '::ffff:10.0.0.5' }))
    expect(result.issues.some((issue) => issue.message.includes('"10.0.0.5"'))).toBe(true)
  })
})

describe('a condition on environment.ip in the spelling the request carries', () => {
  it.each([
    ['eq', '10.0.0.5'],
    ['eq', '2001:db8::1'],
    ['eq', '::1'],
    ['eq', 'fe80::1%eth0'],
    ['in', ['10.0.0.5', '2001:db8::1']],
    ['starts_with', '10.0.'],
    ['starts_with', '2001:db8:'],
    ['ends_with', '.5'],
    ['contains', '0.0'],
    ['eq', '$subject.attributes.lastIp'],
    ['matches', '^10\\.0\\.0\\.[0-9]+$'],
    ['matches', '^2001:db8:'],
    ['matches', '^(?:10|192)\\.'],
    ['matches', '^(?<net>10)\\.(?=0)'],
    ['matches', '^[0-9a-f:]+$'],
  ])('%s %j says nothing', (operator, value) => {
    expect(ipWarnings({ field: 'environment.ip', operator, value })).toEqual([])
  })

  it('a field other than environment.ip says nothing of an address', () => {
    expect(ipWarnings({ field: 'subject.attributes.ip', operator: 'eq', value: '::ffff:10.0.0.5' })).toEqual([])
  })
})

// SECURITY: the validator reads untrusted rows, from savePolicy and import among others, so a check here must cost no
// more than the length of what it reads. A pattern that overlapped its own repeats took seconds on one long run of hex
// digits, while the engine was blocked.
describe('the spelling checks cost a bounded amount on any input', () => {
  const HEX_RUN = 'A'.repeat(100_000)

  it.each([
    ['matches', HEX_RUN],
    ['matches', `${HEX_RUN}:`],
    ['eq', HEX_RUN],
    ['starts_with', HEX_RUN],
    ['in', [HEX_RUN, `::ffff:${HEX_RUN}`]],
  ])('%s on a 100,000-char hex run is refused for its length, and its spelling is never read', (operator, value) => {
    const started = Date.now()
    const result = validatePolicy(denyOn({ field: 'environment.ip', operator, value }))
    expect(Date.now() - started).toBeLessThan(1000)
    expect(result.valid).toBe(false)
    expect(result.issues.filter((issue) => issue.message.includes('environment.ip'))).toEqual([])
  })

  it('a pattern of the longest length allowed is still read', () => {
    const pattern = `^${'A'.repeat(120)}:`
    const started = Date.now()
    expect(ipWarnings({ field: 'environment.ip', operator: 'matches', value: pattern })).toHaveLength(1)
    expect(Date.now() - started).toBeLessThan(1000)
  })
})
