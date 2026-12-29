import { describe, expect, it } from 'vitest'
import type { AccessControl } from '../../types'
import { validatePolicy } from '../../validate/validate'
import { detectCatastrophicRegex } from '../conditions.libs'

// A matcher that backtracks tries every way to read a value before it answers no. Two parts that can read the same
// characters give it a way for every place to split them, so a short pattern can keep it busy for seconds, or for good.

const raw = String.raw

/** Letters that are each read at most once, so that a part of this is as many optional parts as it holds letters. */
const OPTIONAL = [...'abcdefghijklmnopqrstuvwABCDEFGHIJKLMNOPQRSTUVW'].map((letter) => `${letter}?`).join('')

/** Optional parts around counts and captures, which V8 is slow to compile after a `^` that cannot be first. */
const MIDDLE =
  '(d?e?(f)?g?h?i?j?k?l?m?n?o?p??q?r?(s?t?u{4}v?w?z??A?B?C?)D?E?F?G?H?I?J?K?L{4}M?N?O?P?Q?R?S?T?U{0,2})?(V)?W?(Y)?'

/** Patterns that took between a quarter of a second and forever on a value of at most 2,048 characters. */
const SLOW: Record<string, readonly string[]> = {
  'repeats inside groups': [
    raw`^(\d+)(\d+)(\d+)x`,
    raw`^((?:ab)+)((?:ab)+)((?:ab)+)((?:ab)+)x`,
    raw`^(\d+)(\d+)(\d+)(\d+)x`,
    raw`^(?:(a+)){2}(?:(a+)){2}x`,
    raw`(?=(\w+)(\w+)(\w+)x)`,
    raw`^(?=(a+)(a+)(a+)(a+)x)`,
    raw`(?<=x(a+)(a+)(a+))b`,
    raw`(?<=x(\w+)(\w+))b`,
    raw`(?<=(x(\w+)(\w+)))b`,
    raw`(?<=(?=(a+)(a+)x)a)`, // the lookahead is read forwards, also inside a lookbehind
  ],
  'the open start of a pattern without `^`': [
    raw`(\d+)(\d+)x`,
    raw`a.*a.*x`,
    raw`/.*/.*x`,
    raw`.*/.*x`,
    raw`.*foo.*$`,
    raw`.*foo.*bar`,
    raw`a*b*a*x`,
    raw`.*(?=.*x)y`,
    raw`(?:^b)?(a+)(a+)x`,
  ],
  'a lookahead that reads on at every place': [raw`^(\w+)(\w+)(?=.*)$`, raw`^(\w+)(\w+)(?=(.*))$`],
  'parts that can be left out': [
    raw`^(\w\d?)+$`,
    raw`^(\w-?\w?)+$`,
    raw`^([ab]c?a?)+x`,
    raw`^(a?a?)+x`,
    raw`^(aa?)+x`,
    raw`^a*b*a*c?a*x$`,
    `${'a?'.repeat(60)}x`,
  ],
  'a group repeated a fixed number of times': [
    raw`^(.*,){3}P`,
    raw`^(.*,){11}P`,
    raw`^(a+){20}x`,
    raw`^(a?){30}x`,
    raw`^(?:a?){60}x`,
    raw`^(a?){300}x`,
    raw`^(a|a){30}x`,
    raw`^(a{1,2}){30}x`,
    raw`^(a?[ab][bc][cd]d?){30}x`, // the two ways are one character apart all along
  ],
  'counted repeats': [raw`^a{1,999}a{1,999}a{1,999}x`, raw`a{1,99}a{1,99}a{1,99}x`],
  'branches that match nothing': [
    `${'(|)'.repeat(40)}x`,
    `^${'(a|)'.repeat(28)}x`,
    raw`^((|){30}){30}x`,
    raw`a(|){300}x`,
    raw`^(|){8}(a+)(a+)x`,
    raw`^(a+)(|){8}(a+)x`,
    raw`^(?:(?:|)ab){200}x`,
  ],
  'letters written as escapes': [
    raw`^\x61+\x61+\x61+\x61+x`,
    raw`^(\x61+)(a+)(\u0061+)x`,
    raw`^([^\x00-\x60]+)(a+)(a+)x`,
  ],
  'control characters in a class': [raw`^([\c1]+)([\c1]+)([\c1]+)x`, raw`^([\c_]+)([\c_]+)([\c_]+)x`],
  'the name of a group that is not there': [raw`^\k<(a+)+>`, raw`^\k<(a+)(a+)(a+)(a+)>`],
  'braces that hold no number': [raw`x{a+a+a+a+a+b}`, raw`^{(a+)(a+)(a+)}`],
  'two overlaps one after the other': [raw`^a+-?a+b+-?b+x`],
  'a backreference that can read what follows': [raw`^(a+)\1(a+)(a+)x`],
  // Node 24 and 25 read some parts of `(?i:...)` with their case, and some parts after one without it.
  'parts that ignore case': [raw`^A+(?i:|[^a]+)A+(?i:|[^a]+)x`, raw`^(?i:K)+[^\WA-Z\d_]+(?i:K)+[^\WA-Z\d_]+x`],
  // Up to Node 25, comparing a character outside Latin-1 that way takes as long as a hundred other steps.
  'a backreference that ignores case': [
    raw`^(?=(.{1918})).{0,50}.{0,42}.{0,36}(?i:\1x)`,
    raw`^(?=(.{1800})).{0,99}.{0,99}(?i:\1x)`,
    raw`(.*)(?i:\1)x`,
  ],
  // Up to Node 25 such a class is tested outside the compiled pattern, ten times slower, on a value with a character
  // outside Latin-1.
  'a class of more than 16 ranges': [raw`.{0,99}[\s\w#%)]+[^\s\w#%)]`, raw`.{0,99}[^\s<>()\[\]\\.,;:@"]+@`],
  // Before it runs a pattern, V8 looks at every way to read its first 8 characters, at every place where it may start.
  'many ways to read a few characters': [
    `${OPTIONAL.slice(0, 72)}xyzXYZ_-`,
    `(?:||||)(?:||||)${OPTIONAL.slice(0, 60)}xyzXYZ_-`,
    `^x[^]*?${OPTIONAL.slice(0, 68)}xyzXYZ_-`,
    `^(?=[^]*?${OPTIONAL.slice(0, 68)}xyzXYZ_-)`,
  ],
  'a start after every line break': [raw`(?m:^)[^]*,[^]*,P`, raw`(?m:^)[^]*,[^]*P`],
  // V8 then takes every part before the `^` to read 255 characters. Each of these took 0.35 to 0.54 seconds to compile
  // on Node 22, 24 and 25.
  'a start after a part that reads a character': [
    `a?|b?c?${MIDDLE}(^)Z*0^`,
    `b?c?${MIDDLE}^x`,
    `(?=b?c?${MIDDLE}Z*0^)x`,
  ],
}

/** Patterns a policy would hold, or that look like a slow one and are not. */
const FINE: Record<string, readonly string[]> = {
  addresses: [
    raw`^[^@\s]+@[^@\s]+\.[^@\s]+$`,
    raw`[\w.-]+@[\w.-]+\.\w+`,
    raw`^[\w.-]+@(example\.com|example\.org)$`,
    raw`^(\d{1,3}\.){3}\d{1,3}$`,
    raw`^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$`,
    raw`([0-9a-f]{1,4}:){7}[0-9a-f]{1,4}`,
    raw`^([0-9A-F]{2}:){31}[0-9A-F]{2}$`,
    raw`^([0-9A-F]{2}[:-]?)+$`,
    raw`^([a-z0-9]{1,63}\.){3}[a-z]{2,63}$`,
    raw`^https?://[^/]+\.example\.com(/.*)?$`,
  ],
  'ids, dates and numbers': [
    raw`^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
    raw`^arn:aws:[a-z0-9-]*:[a-z0-9-]*:\d{12}:.*$`,
    raw`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`,
    raw`^[0-9a-f]{512}$`,
    raw`^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:\d\d)$`,
    raw`^\d{1,3}(,?\d{3})*$`,
    raw`(,?\d{3})*`,
    raw`(\d\d?:)+`,
    raw`^-?\d+(\.\d+)?([eE][+-]?\d+)?$`,
    raw`^(\w+)-\1$`,
    raw`^\w+\b\w+$`,
  ],
  'paths and user agents': [
    raw`^tenant-\d+/projects/[^/]+/docs/[^/]+$`,
    raw`/api/.*/users/.*$`,
    raw`.*\.(png|jpe?g|gif|svg)$`,
    raw`.*admin.*`,
    raw`(bot|crawler|spider|curl|wget)`,
    raw`Windows.*Chrome.*Safari`,
    raw`iPhone.*OS.*Mobile`,
    raw`(Windows|Macintosh).*(Chrome|Firefox).*(Safari|Gecko)`,
    raw`foo.*bar.*baz`,
  ],
  lookarounds: [
    raw`^(?=[^A-Z]*[A-Z])(?=[^a-z]*[a-z])(?=\D*\d).{8,}$`,
    raw`^(?=.{1,64}$)[a-z.]+$`,
    raw`^(?:(?!admin).)*$`,
    raw`<(?:(?!>).)*>`,
    raw`(?<=x(a+)(b+)(c+))d`,
  ],
  'long texts of one kind': [raw`^.{1,255}$`, raw`a{1,1000}`, raw`a{100000000}`, raw`^[\w-]{1,64}$`, raw`^\s*\S+\s*$`],
  'parts that ignore case': [
    raw`(?i:^admin-)`,
    // One group per branch: V8 before 15.0 misreads `^(?i:admin|editor)$`, which is refused for that.
    raw`^(?:(?i:admin)|(?i:editor))$`,
    raw`(?i:^.*admin.*$)`,
    raw`^(?i:[a-z0-9._%+-]+)@example\.com$`,
  ],
  'a start in a group': [raw`(^admin|^editor)-\w+$`, raw`(^.*-prod)$`, raw`(?:^|,)admin(?:,|$)`, raw`\b^admin`],
  'a start in a lookbehind': [raw`(?<=^|,)admin`, raw`x(?<=^x)y`, raw`(?<=^a\w*)b`],
  'an end that cannot fail': [raw`.*\.(js|css)(\?.*)?`, raw`.*-prod(-.*)?`, raw`(.*)/(.*)`],
  'classes of many ranges': [raw`^[^\s@]+@[^\s@]+$`, raw`[^\s<>()\[\]\\.,;:@"]+@example\.com$`],
}

describe('a pattern that can take too many steps is refused', () => {
  // A guard that tries the pattern out is as slow as the pattern. With one more `(|)` it took twice as long.
  it('without running any of it', () => {
    expect(detectCatastrophicRegex(`a+(${'(|)'.repeat(28)})a+`).safe).toBe(false)
  })

  // Asked about each sample, the engine tries every way through the lookahead. With one more `(|)` it took twice as long.
  it('without asking the engine about a lookaround', () => {
    expect(detectCatastrophicRegex(`a+(?=${'(|)'.repeat(28)}x)a+`).safe).toBe(false)
  })

  // Going through every round of every round took most of a minute here, and forty times that with one more level.
  it('without writing out all rounds of a group that holds nothing', () => {
    expect(detectCatastrophicRegex(`${'('.repeat(5)}${'){60}'.repeat(5)}x`).safe).toBe(false)
  })

  for (const [why, patterns] of Object.entries(SLOW)) {
    it.each(patterns)(`${why}: %s`, (pattern) => {
      expect(detectCatastrophicRegex(pattern).safe).toBe(false)
    })
  }

  it.each([
    [
      raw`.*foo.*$`,
      'too many ways to split a value between its parts (e.g. `.*foo.*$` or `(\\d+)(\\d+)x`) - backtracking risk',
    ],
    [
      `${OPTIONAL.slice(0, 72)}xyzXYZ_-`,
      'too many ways to read 8 characters in a row (e.g. 30 optional letters) - slow to compile',
    ],
    [raw`a?^b`, '`^` after a part that can read a character (e.g. `a?^b`) - write it first; slow to compile'],
  ])('names what makes %s slow', (pattern, reason) => {
    expect(detectCatastrophicRegex(pattern)).toEqual({ reason, safe: false })
  })

  // It would need to know where Node 24 and 25 apply a `(?m:`. A line start after a part is rare, and `(?<=\n)` says it.
  it.each([
    raw`a\n(?m:^)b`,
    raw`[^]*(?m:^)admin`,
    raw`(?:a|)(?=^b)`,
    raw`(?:a){2}(?:^)`,
    raw`(?:^a)+`,
    raw`\1^(a)`,
    raw`(?<=(?=^a)a)b`,
  ])('judges every `^` after a part that can read a character: %s', (pattern) => {
    expect(detectCatastrophicRegex(pattern).safe).toBe(false)
  })

  for (const [what, patterns] of Object.entries(FINE)) {
    it.each(patterns)(`still allowed, ${what}: %s`, (pattern) => {
      expect(detectCatastrophicRegex(pattern)).toEqual({ safe: true })
    })
  }
})

// One check runs every pattern a policy holds on the same value. Each under the limit alone, two patterns near it
// cost twice what one may, and ten a second of CPU on every check.
describe('the patterns of one policy share one step budget in validatePolicy()', () => {
  const NEAR_THE_LIMIT = 'foo.*bar.*baz'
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

  it('takes one pattern near the limit', () => {
    expect(detectCatastrophicRegex(NEAR_THE_LIMIT)).toEqual({ safe: true })
    expect(validatePolicy(policyOf(NEAR_THE_LIMIT, '^curl')).valid).toBe(true)
  })

  it('refuses two, the same one twice included, since each leaf runs', () => {
    for (const second of [NEAR_THE_LIMIT, 'qux.*bar.*baz']) {
      const limits = validatePolicy(policyOf(NEAR_THE_LIMIT, second)).issues.filter(
        (issue) => issue.code === 'LIMIT_EXCEEDED',
      )
      expect(limits).toEqual([expect.objectContaining({ path: 'rules[0].conditions.any[1].value', type: 'error' })])
    }
  })

  it('gives each policy a budget of its own', () => {
    expect(validatePolicy(policyOf(NEAR_THE_LIMIT)).valid).toBe(true)
    expect(validatePolicy(policyOf(NEAR_THE_LIMIT)).valid).toBe(true)
  })
})

// The guard on one pattern adds what compiling it costs to the steps it takes; the budget of a policy adds the same.
describe('the step budget of a policy counts what compiling its patterns costs', () => {
  // Few steps to run, many ways for V8 to look ahead when it compiles: about 141 million in all.
  const SLOW_TO_COMPILE = '(?:a|b|c|d|e){8}'
  const policyOf = (count: number): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: 'p',
    name: 'p',
    rules: [
      {
        actions: ['read'],
        conditions: {
          any: Array.from({ length: count }, () => ({
            field: 'environment.userAgent',
            operator: 'matches' as const,
            value: SLOW_TO_COMPILE,
          })),
        },
        effect: 'deny',
        id: 'r',
        priority: 1,
        resources: ['post'],
      },
    ],
  })

  it('takes three, and refuses four', () => {
    expect(detectCatastrophicRegex(SLOW_TO_COMPILE)).toEqual({ safe: true })
    expect(validatePolicy(policyOf(3)).valid).toBe(true)
    expect(validatePolicy(policyOf(4)).issues).toEqual([
      expect.objectContaining({ code: 'LIMIT_EXCEEDED', path: 'rules[0].conditions.any[3].value' }),
    ])
  })
})
