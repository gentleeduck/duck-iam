import { beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../engine'
import { IamError, metaOf } from '../../errors'
import type { AccessControl, IamPrimitives, IamRequest } from '../../types'
import { evalConditionGroup, evaluateOperator as iamEvaluateOperator } from '../conditions'
import { iamClearRegexCache, iamGetCachedRegex } from '../index'
import { parseRegex } from '../regex/regex.parse'

// Lets a test count how often the guard judges a pattern: it parses the pattern each time. Otherwise unchanged.
vi.mock('../regex/regex.parse', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../regex/regex.parse')>()
  return { ...actual, parseRegex: vi.fn(actual.parseRegex) }
})

/**
 * The sources of the patterns compiled while `run` runs. A pattern is compiled for the cache by a first run on `''`, and
 * a check never tests the empty string here.
 */
function compiledIn(run: () => void): string[] {
  const test = vi.spyOn(RegExp.prototype, 'test')
  try {
    run()
    return sourcesTestedOnEmpty(test)
  } finally {
    test.mockRestore()
  }
}

/** {@link compiledIn} for a run that awaits. */
async function compiledInAsync(run: () => Promise<void>): Promise<string[]> {
  const test = vi.spyOn(RegExp.prototype, 'test')
  try {
    await run()
    return sourcesTestedOnEmpty(test)
  } finally {
    test.mockRestore()
  }
}

function sourcesTestedOnEmpty(test: { mock: { calls: unknown[][]; contexts: unknown[] } }): string[] {
  return test.mock.calls.flatMap(([value], i) => {
    const re = test.mock.contexts[i]
    return value === '' && re instanceof RegExp ? [re.source] : []
  })
}

/** How many times the guard has parsed `pattern` so far. */
function guardRuns(pattern: string): number {
  return vi.mocked(parseRegex).mock.calls.filter(([source]) => source === pattern).length
}

function makeReq(overrides: Partial<IamRequest.IAccessRequest> = {}): IamRequest.IAccessRequest {
  return {
    subject: {
      id: 'user-1',
      roles: ['editor'],
      attributes: { department: 'engineering', level: 5 },
    },
    action: 'read',
    resource: {
      type: 'post',
      id: 'post-42',
      attributes: { ownerId: 'user-1', published: true, tags: ['tech', 'news'] },
    },
    ...overrides,
  }
}

describe('condition operators', () => {
  const req = makeReq()

  describe('eq / neq', () => {
    it('eq matches equal values', () => {
      expect(evalConditionGroup(req, { all: [{ field: 'action', operator: 'eq', value: 'read' }] })).toBe(true)
    })

    it('eq rejects unequal values', () => {
      expect(evalConditionGroup(req, { all: [{ field: 'action', operator: 'eq', value: 'write' }] })).toBe(false)
    })

    it('neq matches unequal values', () => {
      expect(evalConditionGroup(req, { all: [{ field: 'action', operator: 'neq', value: 'write' }] })).toBe(true)
    })
  })

  describe('gt / gte / lt / lte', () => {
    it('gt compares numbers', () => {
      expect(evalConditionGroup(req, { all: [{ field: 'subject.attributes.level', operator: 'gt', value: 3 }] })).toBe(
        true,
      )
      expect(evalConditionGroup(req, { all: [{ field: 'subject.attributes.level', operator: 'gt', value: 5 }] })).toBe(
        false,
      )
    })

    it('gte includes equal', () => {
      expect(evalConditionGroup(req, { all: [{ field: 'subject.attributes.level', operator: 'gte', value: 5 }] })).toBe(
        true,
      )
    })

    it('lt compares numbers', () => {
      expect(evalConditionGroup(req, { all: [{ field: 'subject.attributes.level', operator: 'lt', value: 10 }] })).toBe(
        true,
      )
      expect(evalConditionGroup(req, { all: [{ field: 'subject.attributes.level', operator: 'lt', value: 5 }] })).toBe(
        false,
      )
    })

    it('lte includes equal', () => {
      expect(evalConditionGroup(req, { all: [{ field: 'subject.attributes.level', operator: 'lte', value: 5 }] })).toBe(
        true,
      )
    })

    // SECURITY: `false` retired a deny on a field that arrives as text, as a Postgres `numeric` does.
    it('numeric ops refuse a field that is there and is not a number', () => {
      expect(() => evalConditionGroup(req, { all: [{ field: 'action', operator: 'gt', value: 3 }] })).toThrow(
        'IAM_CONDITION_OPERAND_TYPE',
      )
    })
  })

  describe('in / nin', () => {
    it('in checks if value is in array', () => {
      expect(evalConditionGroup(req, { all: [{ field: 'action', operator: 'in', value: ['read', 'write'] }] })).toBe(
        true,
      )
      expect(evalConditionGroup(req, { all: [{ field: 'action', operator: 'in', value: ['write', 'delete'] }] })).toBe(
        false,
      )
    })

    it('in with array field checks intersection', () => {
      expect(
        evalConditionGroup(req, {
          all: [{ field: 'resource.attributes.tags', operator: 'in', value: ['tech', 'sports'] }],
        }),
      ).toBe(true)
      expect(
        evalConditionGroup(req, {
          all: [{ field: 'resource.attributes.tags', operator: 'in', value: ['sports', 'music'] }],
        }),
      ).toBe(false)
    })

    it('nin is the negation of in', () => {
      expect(evalConditionGroup(req, { all: [{ field: 'action', operator: 'nin', value: ['write', 'delete'] }] })).toBe(
        true,
      )
      expect(evalConditionGroup(req, { all: [{ field: 'action', operator: 'nin', value: ['read', 'write'] }] })).toBe(
        false,
      )
    })
  })

  describe('contains / not_contains', () => {
    it('array contains scalar', () => {
      expect(
        evalConditionGroup(req, { all: [{ field: 'subject.roles', operator: 'contains', value: 'editor' }] }),
      ).toBe(true)
      expect(evalConditionGroup(req, { all: [{ field: 'subject.roles', operator: 'contains', value: 'admin' }] })).toBe(
        false,
      )
    })

    // SECURITY: array membership, not substring, so a CSV `groups` claim cannot satisfy `contains 'admins'`.
    it('refuses a string field rather than matching a substring', () => {
      expect(() =>
        evalConditionGroup(req, {
          all: [{ field: 'subject.attributes.department', operator: 'contains', value: 'engine' }],
        }),
      ).toThrow('IAM_CONDITION_OPERAND_TYPE')
    })

    // A present non-array field is refused by both, so neither can be skipped through its type.
    it('refuses not_contains on a string field too', () => {
      expect(() =>
        evalConditionGroup(req, {
          all: [{ field: 'subject.attributes.department', operator: 'not_contains', value: 'sales' }],
        }),
      ).toThrow('IAM_CONDITION_OPERAND_TYPE')
    })

    // An absent field is a different case from a wrongly-typed one: an empty
    // list contains nothing, so `not_contains` still holds.
    it('not_contains holds for an absent field', () => {
      expect(
        evalConditionGroup(req, {
          all: [{ field: 'subject.attributes.nope', operator: 'not_contains', value: 'anything' }],
        }),
      ).toBe(true)
    })

    it('not_contains is the negation', () => {
      expect(
        evalConditionGroup(req, { all: [{ field: 'subject.roles', operator: 'not_contains', value: 'admin' }] }),
      ).toBe(true)
      expect(
        evalConditionGroup(req, { all: [{ field: 'subject.roles', operator: 'not_contains', value: 'editor' }] }),
      ).toBe(false)
    })
  })

  describe('starts_with / ends_with', () => {
    it('starts_with checks string prefix', () => {
      expect(
        evalConditionGroup(req, {
          all: [{ field: 'subject.attributes.department', operator: 'starts_with', value: 'eng' }],
        }),
      ).toBe(true)
      expect(
        evalConditionGroup(req, {
          all: [{ field: 'subject.attributes.department', operator: 'starts_with', value: 'mark' }],
        }),
      ).toBe(false)
    })

    it('ends_with checks string suffix', () => {
      expect(
        evalConditionGroup(req, {
          all: [{ field: 'subject.attributes.department', operator: 'ends_with', value: 'ing' }],
        }),
      ).toBe(true)
    })

    it('refuses a field that is there and is not a string', () => {
      expect(() =>
        evalConditionGroup(req, {
          all: [{ field: 'subject.attributes.level', operator: 'starts_with', value: '5' }],
        }),
      ).toThrow('IAM_CONDITION_OPERAND_TYPE')
    })
  })

  describe('matches', () => {
    it('tests regex patterns', () => {
      expect(
        evalConditionGroup(req, {
          all: [{ field: 'subject.attributes.department', operator: 'matches', value: '^eng.*ing$' }],
        }),
      ).toBe(true)
      expect(
        evalConditionGroup(req, {
          all: [{ field: 'subject.attributes.department', operator: 'matches', value: '^marketing$' }],
        }),
      ).toBe(false)
    })

    // Refusals, not misses: Indeterminate, since `false` would retire a deny rule. See `IAM_CONDITION_PATTERN_REFUSED`.
    it('refuses an invalid regex as Indeterminate', () => {
      expect(() =>
        evalConditionGroup(req, {
          all: [{ field: 'subject.attributes.department', operator: 'matches', value: '[invalid' }],
        }),
      ).toThrow('IAM_CONDITION_PATTERN_REFUSED')
    })

    it('refuses overly long patterns as Indeterminate (ReDoS protection)', () => {
      const longPattern = 'a'.repeat(600)
      expect(() =>
        evalConditionGroup(req, {
          all: [{ field: 'subject.attributes.department', operator: 'matches', value: longPattern }],
        }),
      ).toThrow('IAM_CONDITION_PATTERN_REFUSED')
    })
  })

  describe('exists / not_exists', () => {
    it('exists returns true for present fields', () => {
      expect(evalConditionGroup(req, { all: [{ field: 'subject.id', operator: 'exists' }] })).toBe(true)
    })

    it('exists returns false for null/undefined fields', () => {
      expect(evalConditionGroup(req, { all: [{ field: 'subject.attributes.missing', operator: 'exists' }] })).toBe(
        false,
      )
    })

    it('not_exists returns true for missing fields', () => {
      expect(evalConditionGroup(req, { all: [{ field: 'subject.attributes.missing', operator: 'not_exists' }] })).toBe(
        true,
      )
    })
  })

  describe('subset_of / superset_of', () => {
    it('neither holds for a field that is missing, and both refuse one that is not a list', () => {
      for (const operator of ['subset_of', 'superset_of'] as const) {
        const ask = (field: string) => () => evalConditionGroup(req, { all: [{ field, operator, value: [] }] })
        expect(ask('resource.attributes.missing')(), operator).toBe(false)
        for (const field of ['resource.type', 'subject.id']) {
          expect(ask(field), `${field} ${operator}`).toThrow('IAM_CONDITION_OPERAND_TYPE')
        }
      }
    })

    it('subset_of checks if all field items are in value array', () => {
      expect(
        evalConditionGroup(req, {
          all: [{ field: 'resource.attributes.tags', operator: 'subset_of', value: ['tech', 'news', 'sports'] }],
        }),
      ).toBe(true)
      expect(
        evalConditionGroup(req, {
          all: [{ field: 'resource.attributes.tags', operator: 'subset_of', value: ['tech'] }],
        }),
      ).toBe(false)
    })

    it('superset_of checks if field array contains all value items', () => {
      expect(
        evalConditionGroup(req, {
          all: [{ field: 'resource.attributes.tags', operator: 'superset_of', value: ['tech'] }],
        }),
      ).toBe(true)
      expect(
        evalConditionGroup(req, {
          all: [{ field: 'resource.attributes.tags', operator: 'superset_of', value: ['tech', 'sports'] }],
        }),
      ).toBe(false)
    })
  })

  // One shared item is enough for some operators and too little for others, so each place in the list has to count.
  it.each([[['mine', 'x', 'y']], [['x', 'mine', 'y']], [['x', 'y', 'mine']]])(
    'a list operator reads all of %j',
    (list) => {
      const holds = (
        field: IamPrimitives.AttributeValue,
        operator: AccessControl.Operator,
        value: IamPrimitives.AttributeValue,
      ) =>
        evalConditionGroup(makeReq({ resource: { attributes: { field }, type: 'post' } }), {
          all: [{ field: 'resource.attributes.field', operator, value }],
        })

      expect(holds('mine', 'in', list)).toBe(true)
      expect(holds('mine', 'nin', list)).toBe(false)
      expect(holds(list, 'in', ['mine'])).toBe(true)
      expect(holds(['other', 'mine'], 'in', list)).toBe(true)
      expect(holds(list, 'nin', ['mine'])).toBe(false)
      expect(holds(list, 'contains', 'mine')).toBe(true)
      expect(holds(list, 'not_contains', 'mine')).toBe(false)
      expect(holds(list, 'superset_of', ['mine'])).toBe(true)
      expect(holds(['mine'], 'subset_of', list)).toBe(true)
      expect(holds(list, 'subset_of', ['x', 'y'])).toBe(false)
      expect(holds(['x', 'y'], 'superset_of', list)).toBe(false)
    },
  )

  // SECURITY: V8 hashes no more than 16,383 characters of a text, so a `Set` of longer texts of one length puts them all
  // in one place. On Node a `superset_of` over 2,048 labels of 16,384 characters, from a 32 MiB body, took 1.7 seconds a
  // check, against 5 ms for labels one character shorter.
  describe('a list a set operator compares may not hold text over 16,383 characters', () => {
    const long = (n: number, i: number) => `${String(i).padStart(5, '0')}${'x'.repeat(n - 5)}`
    const holds = (field: unknown, operator: AccessControl.Operator, value: unknown, attributes = {}) =>
      evalConditionGroup(
        makeReq({
          resource: { attributes: { field: field as IamPrimitives.AttributeValue, ...attributes }, type: 'post' },
        }),
        {
          all: [{ field: 'resource.attributes.field', operator, value } as AccessControl.ICondition],
        },
      )

    const detailOf = (ask: () => unknown): string => {
      try {
        ask()
      } catch (err) {
        return metaOf(err as IamError<'IAM_CONDITION_OPERAND_TYPE'>, 'IAM_CONDITION_OPERAND_TYPE').detail
      }
      throw new Error('expected a refusal')
    }

    it.each(['in', 'nin', 'subset_of', 'superset_of'] as const)('in a list field, under %s', (operator) => {
      const field = [long(16_384, 0), 'b']
      expect(detailOf(() => holds(field, operator, ['a', 'b']))).toMatch(/text of 16384 characters at index 0/)
    })

    it.each(['in', 'nin', 'subset_of', 'superset_of'] as const)(
      'in a list the request hands the operand, under %s',
      (operator) => {
        const value = '$resource.attributes.labels'
        expect(detailOf(() => holds(['a'], operator, value, { labels: ['a', long(16_384, 1)] }))).toMatch(
          /operand reference .* holds text of 16384 characters at index 1/,
        )
      },
    )

    it("CONTROL: a list a rule is written with is the author's, and is compared", () => {
      expect(holds('a', 'in', ['a', long(16_384, 0)])).toBe(true)
    })

    it('CONTROL: a list of texts of 16,383 characters is compared, through a Set when long', () => {
      const labels = Array.from({ length: 100 }, (_, i) => long(16_383, i))
      expect(holds(labels, 'superset_of', labels.slice(0, 80))).toBe(true)
      expect(holds(labels.slice(0, 80), 'subset_of', labels)).toBe(true)
      expect(holds(labels.slice(0, 80), 'superset_of', labels)).toBe(false)
      expect(holds(labels[3], 'in', labels)).toBe(true)
      expect(holds(long(16_384, 0), 'eq', long(16_384, 0))).toBe(true)
      expect(holds([long(16_384, 0)], 'contains', long(16_384, 0))).toBe(true)
    })
  })
})

describe('condition groups', () => {
  const req = makeReq()

  it('all: requires every condition to pass', () => {
    const group: AccessControl.IConditionGroup = {
      all: [
        { field: 'action', operator: 'eq', value: 'read' },
        { field: 'subject.id', operator: 'eq', value: 'user-1' },
      ],
    }
    expect(evalConditionGroup(req, group)).toBe(true)
  })

  it('all: fails if any condition fails', () => {
    const group: AccessControl.IConditionGroup = {
      all: [
        { field: 'action', operator: 'eq', value: 'read' },
        { field: 'subject.id', operator: 'eq', value: 'user-999' },
      ],
    }
    expect(evalConditionGroup(req, group)).toBe(false)
  })

  it('any: passes if at least one condition passes', () => {
    const group: AccessControl.IConditionGroup = {
      any: [
        { field: 'action', operator: 'eq', value: 'write' },
        { field: 'action', operator: 'eq', value: 'read' },
      ],
    }
    expect(evalConditionGroup(req, group)).toBe(true)
  })

  it('any: fails if all conditions fail', () => {
    const group: AccessControl.IConditionGroup = {
      any: [
        { field: 'action', operator: 'eq', value: 'write' },
        { field: 'action', operator: 'eq', value: 'delete' },
      ],
    }
    expect(evalConditionGroup(req, group)).toBe(false)
  })

  it('none: passes if no conditions pass', () => {
    const group: AccessControl.IConditionGroup = {
      none: [
        { field: 'action', operator: 'eq', value: 'write' },
        { field: 'action', operator: 'eq', value: 'delete' },
      ],
    }
    expect(evalConditionGroup(req, group)).toBe(true)
  })

  it('none: fails if any condition passes', () => {
    const group: AccessControl.IConditionGroup = {
      none: [
        { field: 'action', operator: 'eq', value: 'read' },
        { field: 'action', operator: 'eq', value: 'delete' },
      ],
    }
    expect(evalConditionGroup(req, group)).toBe(false)
  })

  it('nested groups work', () => {
    const group: AccessControl.IConditionGroup = {
      all: [
        { field: 'action', operator: 'eq', value: 'read' },
        {
          any: [
            { field: 'subject.id', operator: 'eq', value: 'user-999' },
            { field: 'subject.roles', operator: 'contains', value: 'editor' },
          ],
        },
      ],
    }
    expect(evalConditionGroup(req, group)).toBe(true)
  })
})

describe('$-variable resolution in condition values', () => {
  it('resolves $subject.id to the actual subject id', () => {
    const req = makeReq()
    // isOwner check: resource.attributes.ownerId eq $subject.id
    const group: AccessControl.IConditionGroup = {
      all: [{ field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' }],
    }
    expect(evalConditionGroup(req, group)).toBe(true)
  })

  it('fails when $subject.id does not match', () => {
    const req = makeReq({
      resource: {
        type: 'post',
        id: 'post-42',
        attributes: { ownerId: 'user-other', published: true },
      },
    })
    const group: AccessControl.IConditionGroup = {
      all: [{ field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' }],
    }
    expect(evalConditionGroup(req, group)).toBe(false)
  })

  it('resolves $ references for other paths', () => {
    const req = makeReq()
    // Check if resource.attributes.ownerId is in subject.roles (nonsensical but tests resolution)
    const group: AccessControl.IConditionGroup = {
      all: [{ field: 'subject.id', operator: 'eq', value: '$resource.attributes.ownerId' }],
    }
    expect(evalConditionGroup(req, group)).toBe(true)
  })

  it('non-$ values are used literally', () => {
    const req = makeReq()
    const group: AccessControl.IConditionGroup = {
      all: [{ field: 'action', operator: 'eq', value: 'read' }],
    }
    expect(evalConditionGroup(req, group)).toBe(true)
  })
})

describe('matches operator safety (C2)', () => {
  it('refuses $-resolved patterns regardless of attribute content', () => {
    // Even a benign-looking attribute is refused: the regex source must be
    // literal in the policy, not pulled from request data.
    const req = makeReq({
      subject: { id: 'u', roles: [], attributes: { pattern: '^hello$' } },
    })
    const group: AccessControl.IConditionGroup = {
      all: [{ field: 'subject.id', operator: 'matches', value: '$subject.attributes.pattern' }],
    }
    expect(() => evalConditionGroup(req, group)).toThrow('IAM_CONDITION_USER_SOURCED_PATTERN')
  })

  it('accepts literal patterns', () => {
    const req = makeReq({ subject: { id: 'hello', roles: [], attributes: {} } })
    const group: AccessControl.IConditionGroup = {
      all: [{ field: 'subject.id', operator: 'matches', value: '^hello$' }],
    }
    expect(evalConditionGroup(req, group)).toBe(true)
  })

  it('blocks catastrophic regex even if the attribute looks safe', () => {
    // The $-resolved value is refused upfront, so `(a+)+$` is never compiled.
    const req = makeReq({
      subject: { id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!', roles: [], attributes: { p: '^(a+)+$' } },
    })
    const start = performance.now()
    const group: AccessControl.IConditionGroup = {
      all: [{ field: 'subject.id', operator: 'matches', value: '$subject.attributes.p' }],
    }
    expect(() => evalConditionGroup(req, group)).toThrow('IAM_CONDITION_USER_SOURCED_PATTERN')
    // Running it would take seconds.
    expect(performance.now() - start).toBeLessThan(1_000)
  })
})

describe('regex cache LRU (M1)', () => {
  it('a hot pattern survives REGEX_CACHE_MAX cold compiles after it', async () => {
    const { getCachedRegex, regexCache, REGEX_CACHE_MAX } = await import('../conditions.libs')
    regexCache.clear()
    const hot = 'hot-pattern-[a-z]+'
    getCachedRegex(hot)
    for (let i = 0; i < REGEX_CACHE_MAX; i++) getCachedRegex(`cold-${i}`)
    // Touch hot in between so it stays warm
    getCachedRegex(hot)
    for (let i = REGEX_CACHE_MAX; i < REGEX_CACHE_MAX * 2 - 1; i++) getCachedRegex(`cold-${i}`)
    expect(regexCache.has(hot)).toBe(true)
    regexCache.clear()
  })
})

// SECURITY: a check meets a policy's patterns in the same order every time. With more distinct patterns than the LRU
// holds, each was pushed out just before it came round again, so every check compiled and judged every one: 1,000 rules
// took 63 ms to 1.4 s a check. A leaf now keeps the pattern compiled for it.
describe('a policy with more matches patterns than the cache holds', () => {
  const leavesOf = (patterns: readonly string[]): AccessControl.ICondition[] =>
    patterns.map((value) => ({ field: 'subject.id', operator: 'matches', value }))

  it('runs the guard on each pattern once, not on every check', async () => {
    const { REGEX_CACHE_MAX } = await import('../conditions.libs')
    const patterns = Array.from({ length: REGEX_CACHE_MAX + 44 }, (_, i) => `^thrash${i}-[a-z]+$`)
    // A `none` reads every item when none matches, as a check against a policy of such rules does.
    const group: AccessControl.IConditionGroup = { none: leavesOf(patterns) }
    const caches = { path: new Map<string, string[] | null>(), regex: new Map<string, RegExp>() }
    expect(evalConditionGroup(makeReq(), group, 0, caches)).toBe(true)
    const judged = patterns.map(guardRuns)
    for (let round = 0; round < 3; round++) expect(evalConditionGroup(makeReq(), group, 0, caches)).toBe(true)
    expect(patterns.filter((pattern, i) => guardRuns(pattern) > (judged[i] ?? 0))).toEqual([])
    // The cache of patterns keeps its bound: what the leaves keep goes with them.
    expect(caches.regex.size).toBeLessThanOrEqual(REGEX_CACHE_MAX)
  })

  it('a refused pattern on a leaf is judged once too, past the refusals the cache keeps', async () => {
    const { REGEX_CACHE_MAX } = await import('../conditions.libs')
    const patterns = Array.from({ length: REGEX_CACHE_MAX + 4 }, (_, i) => `(refuse${i}+)+`)
    const leaves = leavesOf(patterns)
    const caches = { path: new Map<string, string[] | null>(), regex: new Map<string, RegExp>() }
    for (const leaf of leaves) expect(() => evalConditionGroup(makeReq(), { all: [leaf] }, 0, caches)).toThrow()
    const judged = patterns.map(guardRuns)
    for (const leaf of leaves) expect(() => evalConditionGroup(makeReq(), { all: [leaf] }, 0, caches)).toThrow()
    expect(patterns.filter((pattern, i) => guardRuns(pattern) > (judged[i] ?? 0))).toEqual([])
  })

  // SECURITY: a reload hands the engine new rows, so a leaf's memo is gone with its object. With more patterns than the
  // cache holds, every rebuild of the table judged every one again: 1.0 s for a policy of 1,300 patterns.
  it('a rebuild over new objects that hold the same patterns judges none of them again', async () => {
    const { REGEX_CACHE_MAX } = await import('../conditions.libs')
    const patterns = Array.from({ length: REGEX_CACHE_MAX + 44 }, (_, i) => `^rebuild${i}-[a-z]+$`)
    const caches = { path: new Map<string, string[] | null>(), regex: new Map<string, RegExp>() }
    expect(evalConditionGroup(makeReq(), { none: leavesOf(patterns) }, 0, caches)).toBe(true)
    const judged = patterns.map(guardRuns)
    for (let round = 0; round < 3; round++) {
      expect(evalConditionGroup(makeReq(), { none: leavesOf(patterns) }, 0, caches)).toBe(true)
    }
    expect(patterns.filter((pattern, i) => guardRuns(pattern) > (judged[i] ?? 0))).toEqual([])
  })

  it('another engine cache, or the validator, does not judge a pattern the guard has judged', async () => {
    const { detectCatastrophicRegex, getCachedRegex } = await import('../conditions.libs')
    for (const pattern of ['^judged-once-[a-z]+$', '(judged+)+']) {
      getCachedRegex(pattern, new Map())
      const runs = guardRuns(pattern)
      getCachedRegex(pattern, new Map())
      getCachedRegex(pattern)
      expect(detectCatastrophicRegex(pattern)).toEqual(detectCatastrophicRegex(pattern))
      expect(guardRuns(pattern)).toBe(runs)
    }
  })

  // PERF: a leaf kept the pattern of one cache, so leaves read in turn through two compiled every pattern again on each
  // turn once there were more than the cache holds: 88 ms a check for 1,000 patterns, against 0.2 ms through one.
  it('leaves read in turn through several caches compile nothing once each cache has read them', async () => {
    const { REGEX_CACHE_MAX } = await import('../conditions.libs')
    const patterns = Array.from({ length: REGEX_CACHE_MAX + 44 }, (_, i) => `^turns${i}-[a-z]+$`)
    const group: AccessControl.IConditionGroup = { none: leavesOf(patterns) }
    const engine = { path: new Map<string, string[] | null>(), regex: new Map<string, RegExp>() }
    const other = { path: new Map<string, string[] | null>(), regex: new Map<string, RegExp>() }
    const turns = [engine, other, undefined]
    for (const caches of turns) expect(evalConditionGroup(makeReq(), group, 0, caches)).toBe(true)
    const compiled = compiledIn(() => {
      for (let round = 0; round < 3; round++) {
        for (const caches of turns) expect(evalConditionGroup(makeReq(), group, 0, caches)).toBe(true)
      }
    })
    expect(compiled.filter((source) => patterns.includes(source))).toEqual([])
  })

  // PERF: `explain()` reads conditions through the process-wide cache and a check through the engine's, so explaining
  // between checks compiled every pattern of a policy again on each call: 64 ms an explain for 1,000 patterns, not 7.
  it('explain() between checks compiles no pattern again', async () => {
    const patterns = Array.from({ length: 300 }, (_, i) => `^blocked-${i}-[a-z]+$`)
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'pats',
      name: 'pats',
      rules: [
        ...patterns.map((value, i) => ({
          actions: ['read'],
          conditions: { all: [{ field: 'resource.attributes.slug', operator: 'matches' as const, value }] },
          effect: 'deny' as const,
          id: `r${i}`,
          priority: 10,
          resources: ['doc'],
        })),
        { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'ok', priority: 1, resources: ['*'] },
      ],
    }
    const adapter = new IamMemoryAdapter({ policies: [policy] })
    const engine = new IamEngine({ adapter, hooks: { onError: () => {} }, mode: 'development' })
    const doc = (i: number) => ({ attributes: { slug: `fine-${i}` }, id: `d${i}`, type: 'doc' })
    expect(await engine.can('u', 'read', doc(0))).toBe(true)
    expect((await engine.explain('u', 'read', doc(0))).decision.allowed).toBe(true)
    const compiled = await compiledInAsync(async () => {
      for (let i = 1; i <= 3; i++) {
        expect((await engine.explain('u', 'read', doc(i))).decision.allowed).toBe(true)
        expect(await engine.can('u', 'read', doc(i))).toBe(true)
      }
    })
    expect(compiled.filter((source) => patterns.includes(source))).toEqual([])
  })

  it('a leaf whose pattern was changed is read with the new one', () => {
    const leaf = { field: 'subject.id', operator: 'matches' as const, value: '^user-' }
    const caches = { path: new Map<string, string[] | null>(), regex: new Map<string, RegExp>() }
    expect(evalConditionGroup(makeReq(), { all: [leaf] }, 0, caches)).toBe(true)
    leaf.value = '^admin-'
    expect(evalConditionGroup(makeReq(), { all: [leaf] }, 0, caches)).toBe(false)
    leaf.value = '(a+)+'
    expect(() => evalConditionGroup(makeReq(), { all: [leaf] }, 0, caches)).toThrow('IAM_CONDITION_PATTERN_REFUSED')
  })

  // A refusal that may not recur, such as a full stack while the pattern first runs, is not kept on the leaf: the check
  // that met it is refused, and the next one asks again.
  it('a refusal that may not recur refuses that check and not the later ones', () => {
    const pattern = '^flaky-[a-z]+$'
    const leaf: AccessControl.ICondition = { field: 'subject.id', operator: 'matches', value: pattern }
    const req = makeReq({ subject: { attributes: {}, id: 'flaky-one', roles: [] } })
    const caches = { path: new Map<string, string[] | null>(), regex: new Map<string, RegExp>() }
    const test = RegExp.prototype.test
    let thrown = false
    const spy = vi.spyOn(RegExp.prototype, 'test').mockImplementation(function (this: RegExp, value: string) {
      if (!thrown && this.source === pattern && value === '') {
        thrown = true
        throw new RangeError('Maximum call stack size exceeded')
      }
      return test.call(this, value)
    })
    try {
      expect(() => evalConditionGroup(req, { all: [leaf] }, 0, caches)).toThrow('IAM_CONDITION_PATTERN_REFUSED')
    } finally {
      spy.mockRestore()
    }
    expect(thrown).toBe(true)
    expect(evalConditionGroup(req, { all: [leaf] }, 0, caches)).toBe(true)
  })

  it('iamClearRegexCache makes every leaf ask its cache again', () => {
    const pattern = '^cleared-[a-z]+$'
    const leaf: AccessControl.ICondition = { field: 'subject.id', operator: 'matches', value: pattern }
    expect(evalConditionGroup(makeReq(), { all: [leaf] })).toBe(false)
    const runs = guardRuns(pattern)
    expect(evalConditionGroup(makeReq(), { all: [leaf] })).toBe(false)
    expect(guardRuns(pattern)).toBe(runs)
    iamClearRegexCache()
    expect(evalConditionGroup(makeReq(), { all: [leaf] })).toBe(false)
    // The process-wide cache it reads was cleared, so the pattern was judged again.
    expect(guardRuns(pattern)).toBeGreaterThan(runs)
  })

  it("a leaf read through another cache takes that cache's pattern, so no cache answers for another", () => {
    const leaf: AccessControl.ICondition = { field: 'subject.id', operator: 'matches', value: '^user-' }
    const mine = { path: new Map<string, string[] | null>(), regex: new Map<string, RegExp>() }
    expect(evalConditionGroup(makeReq(), { all: [leaf] }, 0, mine)).toBe(true)
    // A cache of the caller's own, holding what it chose to under the pattern.
    const theirs = { path: new Map<string, string[] | null>(), regex: new Map([['^user-', /^nobody$/]]) }
    expect(evalConditionGroup(makeReq(), { all: [leaf] }, 0, theirs)).toBe(false)
    expect(evalConditionGroup(makeReq(), { all: [leaf] }, 0, mine)).toBe(true)
    // More caches in turn than a leaf keeps patterns for: each still reads its own.
    const more = Array.from({ length: 4 }, () => ({ path: new Map<string, string[] | null>(), regex: new Map() }))
    for (let round = 0; round < 3; round++) {
      for (const caches of [mine, theirs, ...more]) {
        expect(evalConditionGroup(makeReq(), { all: [leaf] }, 0, caches)).toBe(caches !== theirs)
      }
    }
  })
})

// SECURITY: the cached object is the one every check through the process-wide cache runs. Handed out, `compile()`
// rewrote it in place, so a pattern a deny relies on tested another one, which the guard had never judged.
describe('iamGetCachedRegex hands out a copy', () => {
  it('a caller that rewrites what it got changes no check', () => {
    iamClearRegexCache()
    try {
      const pattern = '@evil\\.example$'
      const handed = iamGetCachedRegex(pattern)
      expect(handed).not.toBeNull()
      expect(iamGetCachedRegex(pattern)).not.toBe(handed)
      handed?.compile('^(a+)+$')
      const req = makeReq({ subject: { attributes: { email: 'bob@evil.example' }, id: 'u', roles: [] } })
      const leaf: AccessControl.ICondition = { field: 'subject.attributes.email', operator: 'matches', value: pattern }
      expect(evalConditionGroup(req, { all: [leaf] })).toBe(true)
      expect(iamEvaluateOperator('matches', 'bob@evil.example', pattern)).toBe(true)
    } finally {
      iamClearRegexCache()
    }
  })

  it('the copy has the source and flags of the pattern, and a refused one is still null', () => {
    const copy = iamGetCachedRegex('^copy-[a-z]+$', new Map())
    expect({ flags: copy?.flags, source: copy?.source, test: copy?.test('copy-ok') }).toEqual({
      flags: '',
      source: '^copy-[a-z]+$',
      test: true,
    })
    expect(iamGetCachedRegex('(a+)+', new Map())).toBeNull()
  })
})

describe('a refused pattern costs the guard once', () => {
  // The guard keeps its verdict on a pattern for the process, so a pattern an earlier test met is not judged again.
  beforeEach(() => iamClearRegexCache())

  // Found on 2026-12-22: 79 characters that take the guard tens of milliseconds to refuse, and do not compile.
  const SLOW = '^(\\1){0,200}\\B(\\1)(?:\\1(\\1){00}\\1|)(?m:\\1\\1){*0,200a(?i:{00}(?a.?=a)\\1,(?a{0,):'
  // The same, made to compile. The guard still takes tens of milliseconds to refuse it. Its groups are plain ones, not
  // `(?m:` and `(?i:`, because Node 22, which CI runs, reads no modifier group and would not compile it.
  const SLOW_VALID = '^(\\1){0,200}\\B(\\1)(?:\\1(\\1){00}\\1|)(?:\\1\\1)\\{*0,200a(?:\\{00}(?:a.?=a)\\1,(?:a\\{0,)):'

  it.each([
    ['refused by the guard', '(a+)+'],
    ['slow to refuse', SLOW_VALID],
  ])('a pattern %s is judged once, however many checks meet it', async (_label, pattern) => {
    const { getCachedRegex } = await import('../conditions.libs')
    const cache = new Map<string, RegExp>()
    const before = guardRuns(pattern)
    expect(getCachedRegex(pattern, cache)).toBeNull()
    const once = guardRuns(pattern)
    expect(once).toBeGreaterThan(before)
    for (let i = 0; i < 10; i++) expect(getCachedRegex(pattern, cache)).toBeNull()
    expect(guardRuns(pattern)).toBe(once)
    // Refusals are kept beside the cache, which holds only what compiled.
    expect(cache.size).toBe(0)
  })

  it.each([
    ['slow for the guard', SLOW],
    ['the guard would approve', '[b-a]'],
  ])('a pattern that does not compile, %s, is refused without running the guard', async (_label, pattern) => {
    const { getCachedRegex } = await import('../conditions.libs')
    const cache = new Map<string, RegExp>()
    const before = guardRuns(pattern)
    for (let i = 0; i < 11; i++) expect(getCachedRegex(pattern, cache)).toBeNull()
    expect(guardRuns(pattern)).toBe(before)
    expect(cache.size).toBe(0)
  })

  it('a pattern that compiles is not run until the guard approves it', async () => {
    const { getCachedRegex } = await import('../conditions.libs')
    const test = vi.spyOn(RegExp.prototype, 'test')
    const exec = vi.spyOn(RegExp.prototype, 'exec')
    const ran = (source: string) =>
      [...test.mock.contexts, ...exec.mock.contexts].filter((re) => re instanceof RegExp && re.source === source).length
    try {
      expect(getCachedRegex('(run+)+', new Map())).toBeNull()
      expect(ran('(run+)+')).toBe(0)
      // CONTROL: an approved pattern runs once on the empty string, so the spies see a run.
      expect(getCachedRegex('^ran-[a-z]+$', new Map())).not.toBeNull()
      expect(ran('^ran-[a-z]+$')).toBeGreaterThan(0)
    } finally {
      test.mockRestore()
      exec.mockRestore()
    }
  })

  it('a rule holding one stays Indeterminate on every check, and only the first runs the guard', () => {
    const caches = { path: new Map<string, string[] | null>(), regex: new Map<string, RegExp>() }
    const group: AccessControl.IConditionGroup = {
      all: [{ field: 'subject.id', operator: 'matches', value: SLOW_VALID }],
    }
    const before = guardRuns(SLOW_VALID)
    expect(() => evalConditionGroup(makeReq(), group, 0, caches)).toThrow('IAM_CONDITION_PATTERN_REFUSED')
    const oneJudgement = guardRuns(SLOW_VALID) - before
    for (let i = 0; i < 10; i++) {
      expect(() => evalConditionGroup(makeReq(), group, 0, caches)).toThrow('IAM_CONDITION_PATTERN_REFUSED')
    }
    // Nor does another engine's cache judge it again.
    const other = { path: new Map<string, string[] | null>(), regex: new Map<string, RegExp>() }
    expect(() => evalConditionGroup(makeReq(), group, 0, other)).toThrow('IAM_CONDITION_PATTERN_REFUSED')
    expect(oneJudgement).toBeGreaterThan(0)
    expect(guardRuns(SLOW_VALID) - before).toBe(oneJudgement)
  })

  it('past REGEX_CACHE_MAX refused patterns met in turn, a later round judges none of them again', async () => {
    const { getCachedRegex, REGEX_CACHE_MAX } = await import('../conditions.libs')
    const cache = new Map<string, RegExp>()
    // Each compiles, and the guard refuses each at once: a repeat inside a repeat.
    const patterns = Array.from({ length: REGEX_CACHE_MAX + 1 }, (_, i) => `(scan${i}+)+`)
    for (const pattern of patterns) expect(getCachedRegex(pattern, cache)).toBeNull()
    const judged = patterns.map(guardRuns)
    // As a policy with one refused pattern more than the bound meets them, on every check.
    for (let round = 0; round < 3; round++) {
      for (const pattern of patterns) expect(getCachedRegex(pattern, cache)).toBeNull()
    }
    // The cache keeps the first refusals met, so the last is compiled on each round, but the guard's verdict on it is kept.
    expect(patterns.filter((pattern, i) => guardRuns(pattern) > (judged[i] ?? 0))).toEqual([])
  })

  it('iamClearRegexCache forgets the process-wide refusals and leaves an engine cache its own', async () => {
    const { getCachedRegex } = await import('../conditions.libs')
    // Earlier tests in this file leave process-wide refusals, and the set takes no more once full.
    iamClearRegexCache()
    const tenant = new Map<string, RegExp>()
    const pattern = '(clear+)+'
    getCachedRegex(pattern)
    getCachedRegex(pattern, tenant)
    const runs = guardRuns(pattern)
    getCachedRegex(pattern)
    getCachedRegex(pattern, tenant)
    expect(guardRuns(pattern)).toBe(runs)
    iamClearRegexCache()
    getCachedRegex(pattern, tenant)
    expect(guardRuns(pattern)).toBe(runs)
    getCachedRegex(pattern)
    expect(guardRuns(pattern)).toBeGreaterThan(runs)
    iamClearRegexCache()
  })

  // SECURITY: the guard reads the pattern alone, so its verdict is the same whatever cache asks. An engine cache still
  // keeps only what compiled through it, so no engine is handed another's `RegExp`.
  it('another engine cache refuses a pattern one refused, without judging it again', async () => {
    const { getCachedRegex } = await import('../conditions.libs')
    const pattern = '(tenant+)+'
    const first = new Map<string, RegExp>()
    expect(getCachedRegex(pattern, first)).toBeNull()
    const runs = guardRuns(pattern)
    const second = new Map<string, RegExp>()
    expect(getCachedRegex(pattern, second)).toBeNull()
    expect(guardRuns(pattern)).toBe(runs)
    expect([first.size, second.size]).toEqual([0, 0])
    expect(getCachedRegex('^tenant-[a-z]+$', first)).not.toBe(getCachedRegex('^tenant-[a-z]+$', second))
  })

  it('a pattern longer than the limit is refused without taking a place among the refusals', async () => {
    const { getCachedRegex, MAX_REGEX_LENGTH, REGEX_CACHE_MAX } = await import('../conditions.libs')
    const cache = new Map<string, RegExp>()
    for (let i = 0; i < REGEX_CACHE_MAX - 1; i++) getCachedRegex(`(fill${i}+)+`, cache)
    // Refused before anything reads it, so keeping it would only take the last place.
    const tooLong = `(${'a'.repeat(MAX_REGEX_LENGTH)}+)+`
    for (let i = 0; i < 3; i++) expect(getCachedRegex(tooLong, cache)).toBeNull()
    expect(guardRuns(tooLong)).toBe(0)
    // The last place is still free, so the next refusal is kept: meeting it again does not run the guard.
    const last = '(last+)+'
    expect(getCachedRegex(last, cache)).toBeNull()
    const runs = guardRuns(last)
    expect(getCachedRegex(last, cache)).toBeNull()
    expect(guardRuns(last)).toBe(runs)
    expect(cache.size).toBe(0)
  })

  it('CONTROL: an approved pattern still compiles once and is served from the cache', async () => {
    const { getCachedRegex } = await import('../conditions.libs')
    const cache = new Map<string, RegExp>()
    const pattern = '^approved-[a-z]+$'
    const re = getCachedRegex(pattern, cache)
    const runs = guardRuns(pattern)
    expect(re?.test('approved-ok')).toBe(true)
    expect(getCachedRegex(pattern, cache)).toBe(re)
    expect(guardRuns(pattern)).toBe(runs)
  })
})

describe('matches operator ReDoS hardening (P1)', () => {
  it('refuses a catastrophic pattern on a very long input without running it', async () => {
    const { regexCache } = await import('../conditions.libs')
    regexCache.clear()
    const big = `${'a'.repeat(3000)}!`
    const req = makeReq({ subject: { id: big, roles: [], attributes: {} } })
    const group: AccessControl.IConditionGroup = {
      all: [{ field: 'subject.id', operator: 'matches', value: '(a+)+$' }],
    }
    const start = performance.now()
    let caught: unknown
    try {
      evalConditionGroup(req, group)
    } catch (e) {
      caught = e
    }
    const elapsed = performance.now() - start
    expect(caught).toBeInstanceOf(IamError)
    // The pattern is judged before the value is read, so the refusal names the pattern.
    expect((caught as IamError<'IAM_CONDITION_PATTERN_REFUSED'>).code).toBe('IAM_CONDITION_PATTERN_REFUSED')
    expect(elapsed).toBeLessThan(1_000)
  })

  it('throws IAM_CONDITION_REGEX_INPUT_TOO_LARGE on inputs longer than MAX_REGEX_INPUT_LENGTH instead of returning false', async () => {
    const { MAX_REGEX_INPUT_LENGTH, regexCache } = await import('../conditions.libs')
    regexCache.clear()
    // SECURITY: `false` would flip deny-when-`matches` to allow; the coded throw makes the policy Indeterminate.
    const big = 'a'.repeat(10_000)
    expect(big.length).toBeGreaterThan(MAX_REGEX_INPUT_LENGTH)
    const req = makeReq({ subject: { id: big, roles: [], attributes: {} } })
    const pattern = '^a+$'
    const group: AccessControl.IConditionGroup = {
      all: [{ field: 'subject.id', operator: 'matches', value: pattern }],
    }
    let caught: unknown
    const test = vi.spyOn(RegExp.prototype, 'test')
    try {
      evalConditionGroup(req, group)
    } catch (e) {
      caught = e
    } finally {
      test.mockRestore()
    }
    expect(caught).toBeInstanceOf(IamError)
    const meta = metaOf(
      caught as IamError<'IAM_CONDITION_REGEX_INPUT_TOO_LARGE'>,
      'IAM_CONDITION_REGEX_INPUT_TOO_LARGE',
    )
    expect(meta.field).toBe('subject.id')
    expect(meta.length).toBe(10_000)
    // The operator throws before the pattern runs on the value.
    expect(test.mock.calls.filter(([value]) => value === big)).toEqual([])
  })

  it('deny-when-matches over-length input drops policy (decision = deny, not allow)', async () => {
    const { evaluate } = await import('../../evaluate/evaluate')
    const policy: AccessControl.IPolicy = {
      id: 'deny-evil',
      name: 'Deny evil subjects',
      algorithm: 'deny-overrides',
      rules: [
        {
          id: 'r1',
          effect: 'deny',
          priority: 100,
          actions: ['read'],
          resources: ['post'],
          conditions: { all: [{ field: 'subject.id', operator: 'matches', value: '^evil-' }] },
        },
      ],
    }
    const bigId = 'a'.repeat(10_000)
    const req: IamRequest.IAccessRequest = {
      subject: { id: bigId, roles: [], attributes: {} },
      action: 'read',
      resource: { type: 'post', id: 'post-1', attributes: {} },
    }
    const errors: Array<{ msg: string; policyId: string }> = []
    const decision = evaluate([policy], req, 'deny', 'and', (err, p) =>
      errors.push({ msg: err.message, policyId: p.id }),
    )
    // Critical: NOT `allowed: true`. Final decision must be deny.
    expect(decision.allowed).toBe(false)
    expect(decision.effect).toBe('deny')
    // Denied through the policy-error path, not by the `matches` rule firing.
    expect(decision.reason).toMatch(/No policy applicable|Policy evaluation error/i)
    // onPolicyError was invoked with the tagged error.
    expect(errors).toHaveLength(1)
    expect(errors[0]?.policyId).toBe('deny-evil')
    expect(errors[0]?.msg).toBe('IAM_CONDITION_REGEX_INPUT_TOO_LARGE')
  })

  it('exposes MAX_REGEX_LENGTH tightened to 128', async () => {
    const { MAX_REGEX_LENGTH } = await import('../conditions.libs')
    expect(MAX_REGEX_LENGTH).toBe(128)
  })
})

describe('nesting depth is indeterminate past the bound (MAX_CONDITION_DEPTH)', () => {
  const truthy: AccessControl.ICondition = { field: 'subject.id', operator: 'eq', value: 'user-1' }

  /** `{ all: [{ all: [ ... leaf ] }] }` nested `levels` groups deep. */
  function nest(levels: number, leaf: AccessControl.ICondition): AccessControl.IConditionGroup {
    let group: AccessControl.IConditionGroup = { all: [leaf] }
    for (let i = 1; i < levels; i++) group = { all: [group] }
    return group
  }

  it('evaluates a tree sitting exactly on the depth bound', async () => {
    const { MAX_CONDITION_DEPTH } = await import('../conditions.libs')
    expect(evalConditionGroup(makeReq(), nest(MAX_CONDITION_DEPTH, truthy))).toBe(true)
  })

  // SECURITY: Indeterminate, not `false`, which would retire a deny rule; a deny-bearing policy votes deny.
  it('refuses a tree deeper than the bound even though every leaf is true', async () => {
    const { MAX_CONDITION_DEPTH } = await import('../conditions.libs')
    expect(() => evalConditionGroup(makeReq(), nest(MAX_CONDITION_DEPTH + 1, truthy))).toThrow(
      'IAM_CONDITION_GROUP_INVALID',
    )
  })

  it('an over-deep `none` group is refused rather than negated into a grant', async () => {
    // The reason a verdict is the wrong answer here: whatever value the depth
    // bound returns, an enclosing `none` inverts it. Throwing cannot be negated.
    const { MAX_CONDITION_DEPTH } = await import('../conditions.libs')
    let group: AccessControl.IConditionGroup = { none: [truthy] }
    for (let i = 1; i < MAX_CONDITION_DEPTH + 1; i++) group = { none: [group] }
    expect(() => evalConditionGroup(makeReq(), group)).toThrow('IAM_CONDITION_GROUP_INVALID')
  })
})

describe('condition helpers', () => {
  it('evaluateOperator applies the named operator directly', async () => {
    const { evaluateOperator } = await import('../conditions')
    expect(evaluateOperator('eq', 'a', 'a')).toBe(true)
    expect(evaluateOperator('gt', 5, 3)).toBe(true)
    expect(evaluateOperator('gt', 3, 5)).toBe(false)
    expect(evaluateOperator('not_exists', null, null)).toBe(true)
  })

  it('resolveConditionValue resolves $-references and passes literals through', async () => {
    const { resolveConditionValue } = await import('../conditions')
    const req = makeReq()
    expect(resolveConditionValue(req, '$subject.id')).toBe('user-1')
    expect(resolveConditionValue(req, '$resource.attributes.ownerId')).toBe('user-1')
    expect(resolveConditionValue(req, 'user-1')).toBe('user-1')
    expect(resolveConditionValue(req, 42)).toBe(42)
    // Unknown root resolves to null, not to the literal string.
    expect(resolveConditionValue(req, '$nope.nope')).toBeNull()
  })

  it('isCondition separates leaf conditions from groups', async () => {
    const { isCondition } = await import('../conditions.libs')
    expect(isCondition({ field: 'subject.id', operator: 'eq', value: 'x' })).toBe(true)
    expect(isCondition({ all: [] })).toBe(false)
    expect(isCondition({ any: [] })).toBe(false)
    expect(isCondition({ none: [] })).toBe(false)
  })

  it('isUserSourcedValue flags only $-prefixed strings', async () => {
    const { isUserSourcedValue } = await import('../conditions.libs')
    expect(isUserSourcedValue('$subject.id')).toBe(true)
    expect(isUserSourcedValue('subject.id')).toBe(false)
    expect(isUserSourcedValue('')).toBe(false)
    expect(isUserSourcedValue(null)).toBe(false)
    expect(isUserSourcedValue(42)).toBe(false)
  })
})

describe('per-instance regex cache isolation', () => {
  it('evalMatchesOp compiles into the supplied cache and leaves the global one untouched', async () => {
    const { evalMatchesOp, regexCache } = await import('../conditions.libs')
    const pattern = `^tenant-${Math.random().toString(36).slice(2)}-`
    const tenantCache = new Map<string, RegExp>()
    expect(evalMatchesOp('abc', pattern, tenantCache)).toBe(false)
    expect(tenantCache.has(pattern)).toBe(true)
    expect(regexCache.has(pattern)).toBe(false)
  })

  it('evalMatchesOp rejects over-long patterns without compiling, and non-string operands', async () => {
    const { evalMatchesOp, MAX_REGEX_LENGTH } = await import('../conditions.libs')
    const cache = new Map<string, RegExp>()
    const longPattern = `^${'a'.repeat(MAX_REGEX_LENGTH)}`
    // An over-long PATTERN is a refusal to evaluate, like an over-long input.
    expect(() => evalMatchesOp('aaa', longPattern, cache)).toThrow('IAM_CONDITION_PATTERN_REFUSED')
    expect(cache.size).toBe(0)
    // A non-string operand is stopped earlier by `evalCondition`'s OPERAND_TYPES screen, and is never compiled.
    expect(evalMatchesOp('42', 42, cache)).toBe(false)
    expect(cache.size).toBe(0)
    // A non-string field is a miss once the pattern is judged, so a refused pattern is refused on it too.
    expect(evalMatchesOp(42, '^4', cache)).toBe(false)
    expect(() => evalMatchesOp(42, '(a+)+', cache)).toThrow('IAM_CONDITION_PATTERN_REFUSED')
    expect([...cache.keys()]).toEqual(['^4'])
  })

  it('evalMatchesOp throws on over-length input instead of returning false', async () => {
    const { evalMatchesOp, MAX_REGEX_INPUT_LENGTH } = await import('../conditions.libs')
    const cache = new Map<string, RegExp>()
    expect(() => evalMatchesOp('a'.repeat(MAX_REGEX_INPUT_LENGTH + 1), '^a', cache)).toThrow(
      'IAM_CONDITION_REGEX_INPUT_TOO_LARGE',
    )
  })

  it('clearRegexCache empties the process-wide cache only', async () => {
    const { clearRegexCache, evalMatchesOp, getCachedRegex, regexCache } = await import('../conditions.libs')
    const tenantCache = new Map<string, RegExp>()
    getCachedRegex('^global-')
    evalMatchesOp('tenant-1', '^tenant-', tenantCache)
    expect(regexCache.size).toBeGreaterThan(0)
    clearRegexCache()
    expect(regexCache.size).toBe(0)
    expect(tenantCache.has('^tenant-')).toBe(true)
  })
})

// SECURITY: a request can carry two long lists, one in a body and one a `$`-reference reads, and `includes` once per
// element made a check cost the product of their lengths: two lists of 100,000 numbers took over a second.
describe('in, nin, subset_of and superset_of take time that grows with the lists, not with their product', () => {
  const n = 100_000
  const lastIsOne = Array.from({ length: n }, (_, i) => (i === n - 1 ? 1 : 0))
  const ones: number[] = Array(n).fill(1)
  const twos: number[] = Array(n).fill(2)
  // Each `includes` would scan the whole operand: no element of `in`'s field is in it, and `subset_of`'s match is last.
  const cases: [AccessControl.Operator, number[], number[], boolean][] = [
    ['in', twos, lastIsOne, false],
    ['nin', twos, lastIsOne, true],
    ['subset_of', ones, lastIsOne, true],
    ['superset_of', lastIsOne, ones, true],
  ]

  it.each(cases)('%s on two lists of 100,000 numbers', (operator, field, operand, expected) => {
    const req = makeReq({
      environment: { granted: operand },
      resource: { attributes: { labels: field }, id: 'd1', type: 'doc' },
    })
    const start = performance.now()
    const answer = evalConditionGroup(req, {
      all: [{ field: 'resource.attributes.labels', operator, value: '$environment.granted' }],
    })
    expect(answer).toBe(expected)
    expect(performance.now() - start).toBeLessThan(500)
  })

  // The faster way must answer as `includes` does, on either side of the length where it starts.
  it('answers as includes does, for lists short and long', () => {
    const shared = { k: 1 }
    const pool: IamPrimitives.AttributeValue[] = ['a', 'b', 1, 2, 0, -0, true, false, Number.NaN, '1', shared as never]
    let seed = 7
    const next = () => {
      seed = (seed * 1103515245 + 12345) % 2147483648
      return seed / 2147483648
    }
    const list = () => Array.from({ length: Math.floor(next() * 90) }, () => pool[Math.floor(next() * pool.length)])
    const isScalar = (v: unknown) => typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'
    const naiveIn = (f: unknown, v: unknown) =>
      Array.isArray(v) &&
      (Array.isArray(f) ? f.some((i) => isScalar(i) && v.includes(i)) : isScalar(f) && v.includes(f))
    const naiveSubset = (f: unknown, v: unknown) =>
      Array.isArray(f) && Array.isArray(v) && f.every((i) => v.includes(i))
    for (let round = 0; round < 3000; round++) {
      const f = next() < 0.2 ? pool[Math.floor(next() * pool.length)] : list()
      const v = list()
      expect(iamEvaluateOperator('in', f as never, v as never)).toBe(naiveIn(f, v))
      expect(iamEvaluateOperator('nin', f as never, v as never)).toBe(!naiveIn(f, v))
      expect(iamEvaluateOperator('subset_of', f as never, v as never)).toBe(naiveSubset(f, v))
      expect(iamEvaluateOperator('superset_of', f as never, v as never)).toBe(naiveSubset(v, f))
    }
  })
})
