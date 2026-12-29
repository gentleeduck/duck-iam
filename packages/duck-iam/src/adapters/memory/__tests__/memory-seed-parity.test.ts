import { describe, expect, it } from 'vitest'
import { IamEngine } from '../../../core/engine/engine'
import { type IamError, metaOf } from '../../../core/errors'
import { iamLostInCopy } from '../../../shared/row-copy'
import { IamMemoryAdapter } from '../index'

// Pins that the memory adapter's seed and write paths agree about what the store can hold,
// so a fixture cannot reach a state `assignRole` forbids.
describe('the memory adapter seed agrees with the equivalent write', () => {
  const VIEWER = { id: 'viewer', name: 'Viewer', permissions: [] }
  const DOC = { attributes: {}, type: 'doc' } as const

  describe('a seeded assignment naming a role that is not stored', () => {
    it('is refused, the way assignRole refuses it', () => {
      expect(() => new IamMemoryAdapter({ assignments: { u1: ['ghost'] } })).toThrow('IAM_ROLE_NOT_FOUND')
    })

    it('is worded identically to the write-path refusal', async () => {
      const adapter = new IamMemoryAdapter({ roles: [VIEWER] })
      const fromWrite = await adapter.assignRole('u1', 'ghost').catch((e: unknown) => (e as Error).message)
      let fromSeed = ''
      try {
        new IamMemoryAdapter({ assignments: { u1: ['ghost'] } })
      } catch (e) {
        fromSeed = (e as Error).message
      }
      expect(fromSeed).toBe(fromWrite)
    })

    it('would otherwise have produced an ALLOW from a role that does not exist', async () => {
      // NOTE: `resolveEffectiveRoles` keeps a directly assigned role id; only the seed refusal stops a phantom grant.
      const adapter = new IamMemoryAdapter({
        assignments: { u1: ['ghost'] },
        // `ghost` is declared only so the seed is legal; the rule keys on the role ID, not its permissions.
        policies: [
          {
            algorithm: 'allow-overrides',
            id: 'p',
            name: 'p',
            rules: [
              {
                actions: ['admin'],
                conditions: { all: [{ field: 'subject.roles', operator: 'contains', value: 'ghost' }] },
                effect: 'allow',
                id: 'g',
                priority: 10,
                resources: ['doc'],
              },
            ],
          },
        ],
        roles: [{ id: 'ghost', name: 'Ghost', permissions: [] }],
      })
      const engine = new IamEngine({ adapter, mode: 'production' })
      // With `ghost` genuinely stored, the allow is correct and expected.
      expect(await engine.can('u1', 'admin', DOC)).toBe(true)

      // Deleting it takes the grant with it, and the refusal above stops a seed bringing it back.
      await engine.admin.deleteRole('ghost')
      expect(await engine.can('u1', 'admin', DOC)).toBe(false)
    })

    it('accepts an assignment whose role the same init declares', async () => {
      const adapter = new IamMemoryAdapter({ assignments: { u1: ['viewer'] }, roles: [VIEWER] })
      expect(await adapter.getSubjectRoles('u1')).toEqual(['viewer'])
    })

    it('accepts an empty assignment list and an absent assignments map', () => {
      expect(() => new IamMemoryAdapter({ assignments: { u1: [] } })).not.toThrow()
      expect(() => new IamMemoryAdapter({ roles: [VIEWER] })).not.toThrow()
    })

    it('refuses before recording ANY of that subject’s roles', () => {
      // One bad id rejects the whole seed rather than storing the good ones.
      let adapter: IamMemoryAdapter | undefined
      try {
        adapter = new IamMemoryAdapter({ assignments: { u1: ['viewer', 'ghost'] }, roles: [VIEWER] })
      } catch {
        /* expected */
      }
      expect(adapter).toBeUndefined()
    })
  })

  describe('getSubjectAttributes hands back a copy', () => {
    it('an edit to the returned bag does not reach the store', async () => {
      const adapter = new IamMemoryAdapter({ attributes: { u1: { dept: 'eng' } } })
      const got = await adapter.getSubjectAttributes('u1')
      // An out-of-contract edit on purpose: the mistake the copy exists to contain.
      ;(got as Record<string, unknown>).isAdmin = true
      expect(await adapter.getSubjectAttributes('u1')).toEqual({ dept: 'eng' })
    })

    it('two reads are independent of each other', async () => {
      const adapter = new IamMemoryAdapter({ attributes: { u1: { dept: 'eng' } } })
      const a = await adapter.getSubjectAttributes('u1')
      const b = await adapter.getSubjectAttributes('u1')
      expect(a).not.toBe(b)
      expect(a).toEqual(b)
    })

    it('an edit to the seed object does not reach the store either', async () => {
      const seed = { dept: 'eng' }
      const adapter = new IamMemoryAdapter({ attributes: { u1: seed } })
      seed.dept = 'legal'
      expect(await adapter.getSubjectAttributes('u1')).toEqual({ dept: 'eng' })
    })

    it('still answers {} for a subject with no attributes, and that copy is inert', async () => {
      const adapter = new IamMemoryAdapter({})
      const got = await adapter.getSubjectAttributes('nobody')
      ;(got as Record<string, unknown>).injected = true
      expect(await adapter.getSubjectAttributes('nobody')).toEqual({})
    })

    it('a write still lands, so the copy did not break setSubjectAttributes', async () => {
      const adapter = new IamMemoryAdapter({ attributes: { u1: { dept: 'eng' } } })
      await adapter.setSubjectAttributes('u1', { level: 3 })
      expect(await adapter.getSubjectAttributes('u1')).toEqual({ dept: 'eng', level: 3 })
    })
  })

  // SECURITY: the seed is copied as a save is, and a copy holds only own enumerable data. A condition written as a
  // class came out as `{}`, which reads as no condition, and this store never reads a row back through the validator.
  describe('a seeded row whose copy would lose a key', () => {
    class OwnerOnly {
      get field(): string {
        return 'resource.attributes.ownerId'
      }
      get operator(): string {
        return 'eq'
      }
      get value(): string {
        return '$subject.id'
      }
    }
    const rule = (conditions: unknown) => ({
      actions: ['edit'],
      conditions,
      effect: 'allow',
      id: 'r',
      priority: 1,
      resources: ['doc'],
    })
    const seededPolicy = (conditions: unknown) =>
      ({ algorithm: 'deny-overrides', id: 'p', name: 'p', rules: [rule(conditions)] }) as never
    const seededRole = (conditions: unknown) =>
      ({ id: 'editor', name: 'Editor', permissions: [{ action: 'edit', conditions, resource: 'doc' }] }) as never

    it('is refused for a policy, the way savePolicy refuses it', () => {
      expect(() => new IamMemoryAdapter({ policies: [seededPolicy({ all: [new OwnerOnly()] })] })).toThrow(
        'IAM_VALIDATION_FAILED',
      )
    })

    it('is refused for a role, the way saveRole refuses it', () => {
      expect(() => new IamMemoryAdapter({ roles: [seededRole({ all: [new OwnerOnly()] })] })).toThrow(
        'IAM_VALIDATION_FAILED',
      )
    })

    it("would otherwise have let anyone edit anyone else's doc", async () => {
      let adapter: IamMemoryAdapter | undefined
      try {
        adapter = new IamMemoryAdapter({ policies: [seededPolicy({ all: [new OwnerOnly()] })] })
      } catch {
        /* expected */
      }
      if (adapter === undefined) return
      const engine = new IamEngine({ adapter, mode: 'production' })
      const othersDoc = { attributes: { ownerId: 'u2' }, id: 'd1', type: 'doc' } as const
      expect(await engine.can('u1', 'edit', othersDoc)).toBe(false)
    })

    /** `first`, then holes up to `length`: what `list.length = n` leaves. */
    const sparse = (first: unknown, length: number): unknown[] => {
      const list = [first]
      list.length = length
      return list
    }
    const isU1 = { field: 'subject.id', operator: 'eq', value: 'u1' }

    // PERF: the walk read every index of a list and built an entry and a path for each, so this seed took a second and
    // 240 MB, and one ten times as long ran out of memory. A list with a hole is refused when it is read, and nothing
    // after the hole is read first, so the walk stops there; and it builds a path only for the key it reports.
    it('walks a list a million long that holds one item in under 50 ms', () => {
      const policy = seededPolicy({ all: sparse(isU1, 1_000_000) })
      const copy = structuredClone(policy)
      const started = performance.now()
      expect(iamLostInCopy(policy, copy)).toBeNull()
      expect(performance.now() - started).toBeLessThan(50)
    })

    it('takes such a seed, and refuses every check that reaches the hole', async () => {
      const adapter = new IamMemoryAdapter({ policies: [seededPolicy({ all: sparse(isU1, 1_000_000) })] })
      const engine = new IamEngine({ adapter, mode: 'production' })
      expect(await engine.can('u1', 'edit', { attributes: {}, id: 'd1', type: 'doc' })).toBe(false)
    })

    // What comes after a hole is never read, so the walk need not look: the check refuses at the hole first.
    it('a key lost after a hole lets no one in either', async () => {
      const list = sparse(isU1, 2)
      list.push(new OwnerOnly())
      const adapter = new IamMemoryAdapter({ policies: [seededPolicy({ all: list })] })
      const engine = new IamEngine({ adapter, mode: 'production' })
      const othersDoc = { attributes: { ownerId: 'u2' }, id: 'd1', type: 'doc' } as const
      expect(await engine.can('u1', 'edit', othersDoc)).toBe(false)
      expect(await engine.can('u2', 'edit', othersDoc)).toBe(false)
    })

    it('still names a key lost before the first hole', () => {
      const list: unknown[] = [isU1, new OwnerOnly()]
      list.length = 1_000_000
      expect(() => new IamMemoryAdapter({ policies: [seededPolicy({ all: list })] })).toThrow('IAM_VALIDATION_FAILED')
      expect(iamLostInCopy(seededPolicy({ all: list }), structuredClone(seededPolicy({ all: list })))).toBe(
        'rules[0].conditions.all[1].field',
      )
    })

    // 6.0.0 threw the runtime's own DataCloneError, with no code and no path.
    it('is refused with its code when no copy can be made of it', () => {
      expect(() => new IamMemoryAdapter({ policies: [new Proxy(seededPolicy({ all: [isU1] }), {})] })).toThrow(
        'IAM_VALIDATION_FAILED',
      )
      expect(() => new IamMemoryAdapter({ roles: [seededRole({ all: [new Proxy(isU1, {})] })] })).toThrow(
        'IAM_VALIDATION_FAILED',
      )
    })

    it('CONTROL: a seed that is still malformed but loses nothing goes in as it is', async () => {
      const broken = { algorithm: 'deny-overrides', id: 'p', name: 'p', rules: [{ id: 'r' }] } as never
      const adapter = new IamMemoryAdapter({ policies: [broken] })
      expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['p'])
    })
  })

  // A seed is not validated, so nothing refused a row nested 30 groups deep before the walk for lost keys, which stops at
  // 64 steps. The constructor then said the row held a getter. Such a row grants nothing, since a check refuses a group
  // nested more than 10 deep, and the seed is still refused, now for what is wrong with it.
  describe('a seeded row nested deeper than the copy check walks', () => {
    const nested = (groups: number): unknown => {
      let group: unknown = { all: [{ field: 'subject.id', operator: 'eq', value: 'u1' }] }
      for (let i = 1; i < groups; i++) group = { all: [group] }
      return group
    }
    const policyNested = (groups: number) =>
      ({
        algorithm: 'deny-overrides',
        id: 'p',
        name: 'p',
        rules: [
          { actions: ['edit'], conditions: nested(groups), effect: 'allow', id: 'r', priority: 1, resources: ['doc'] },
        ],
      }) as never
    const roleNested = (groups: number) =>
      ({
        id: 'editor',
        name: 'Editor',
        permissions: [{ action: 'edit', conditions: nested(groups), resource: 'doc' }],
      }) as never
    const issuesOf = (seed: () => unknown): readonly unknown[] => {
      try {
        seed()
      } catch (err) {
        return metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED').issues
      }
      return []
    }

    it.each([
      ['policy', () => new IamMemoryAdapter({ policies: [policyNested(31)] })],
      ['role', () => new IamMemoryAdapter({ roles: [roleNested(31)] })],
    ])('a %s 31 groups deep is refused for its depth, not for a getter', (_kind, seed) => {
      expect(issuesOf(seed)).toEqual([
        expect.stringMatching(
          /^LIMIT_EXCEEDED at "(rules|permissions)\[0\]\.conditions(\.all\[0\])+": is nested deeper /,
        ),
      ])
    })

    it('CONTROL: one 29 groups deep is seeded as it is, and grants nothing', async () => {
      const adapter = new IamMemoryAdapter({ assignments: { u1: ['editor'] }, roles: [roleNested(29)] })
      const engine = new IamEngine({ adapter, mode: 'production' })
      expect(await engine.can('u1', 'edit', DOC)).toBe(false)
    })
  })
})

// SECURITY: the seed walked the attributes record and each bag with Object.entries, so a ban in a bag that was not plain
// own data was dropped with no error, while setAttributes refused the same bag.
describe('a seeded attributes record or bag that is not plain data', () => {
  const policies = [
    {
      algorithm: 'deny-overrides',
      id: 'suspension',
      name: 'Suspension',
      rules: [
        {
          actions: ['*'],
          conditions: { all: [{ field: 'subject.attributes.suspended', operator: 'eq', value: true }] },
          effect: 'deny',
          id: 'banned',
          priority: 0,
          resources: ['*'],
        },
        { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'rest', priority: 0, resources: ['*'] },
      ],
    },
  ] as never
  const roles = [{ id: 'editor', name: 'Editor', permissions: [{ action: 'update', resource: 'post' }] }]
  const post = { attributes: {}, id: 'p1', type: 'post' } as const
  const seeded = (attributes: unknown) =>
    new IamMemoryAdapter({ assignments: { u: ['editor'] }, attributes: attributes as never, policies, roles })
  class Flags {
    get suspended(): boolean {
      return true
    }
  }
  class OwnFlags {
    suspended = true
  }

  it.each([
    ['a Map', () => new Map([['u', { suspended: true }]])],
    ['Object.create(record)', () => Object.create({ u: { suspended: true } })],
  ])('refuses a record that is %s', (_label, make) => {
    expect(() => seeded(make())).toThrow(
      expect.objectContaining({
        code: 'IAM_ENGINE_INVALID_CONFIG',
        meta: expect.objectContaining({ field: 'attributes' }),
      }),
    )
  })

  it.each([
    ['a class with a getter', () => new Flags(), 'not-plain'],
    ['a class with its own field', () => new OwnFlags(), 'not-plain'],
    ['Object.create(bag)', () => Object.create({ suspended: true }), 'not-plain'],
    ['a key that is not enumerable', () => Object.defineProperty({}, 'suspended', { value: true }), 'not-plain'],
    ['a nested value', () => ({ suspended: { since: { year: 2026 } } }), 'not-storable'],
  ])('refuses a bag that is %s, as setAttributes does', async (_label, make, reason) => {
    expect(() => seeded({ u: make() })).toThrow(
      expect.objectContaining({ code: 'IAM_ATTRIBUTES_INVALID', meta: expect.objectContaining({ reason }) }),
    )
    const adapter = new IamMemoryAdapter({ roles })
    await expect(adapter.setSubjectAttributes('u', make() as never)).rejects.toThrow(
      expect.objectContaining({ code: 'IAM_ATTRIBUTES_INVALID', meta: expect.objectContaining({ reason }) }),
    )
  })

  it('refuses an assignments record that is a Map', () => {
    expect(() => new IamMemoryAdapter({ assignments: new Map([['u', ['editor']]]) as never, roles })).toThrow(
      expect.objectContaining({
        code: 'IAM_ENGINE_INVALID_CONFIG',
        meta: expect.objectContaining({ field: 'assignments' }),
      }),
    )
  })

  it.each([
    ['a literal', () => ({ u: { suspended: true } })],
    ['JSON.parse', () => JSON.parse('{"u":{"suspended":true}}')],
    ['Object.fromEntries', () => Object.fromEntries([['u', { suspended: true }]])],
    ['a null-prototype record', () => Object.assign(Object.create(null), { u: { suspended: true } })],
  ])('CONTROL: keeps the ban of a record built as %s', async (_label, make) => {
    const engine = new IamEngine({ adapter: seeded(make()), mode: 'production' })
    expect(await engine.can('u', 'update', post)).toBe(false)
  })
})
