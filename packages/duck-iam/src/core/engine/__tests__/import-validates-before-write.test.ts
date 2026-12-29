import { describe, expect, it, vi } from 'vitest'
import { IamHttpAdapter } from '../../../adapters/http'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { hasIamErrorCode, type IamError, metaOf, throwIamError } from '../../errors'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

const goodPolicy = (id: string): AccessControl.IPolicy => ({
  id,
  name: id,
  algorithm: 'deny-overrides',
  rules: [
    { id: `${id}-r`, effect: 'deny', priority: 1, actions: ['read'], resources: ['post'], conditions: { all: [] } },
  ],
})

const goodRole = (id: string): AccessControl.IRole => ({ id, name: id, permissions: [] })

function engineWith(policies: AccessControl.IPolicy[], roles: AccessControl.IRole[] = []) {
  const adapter = new IamMemoryAdapter({ assignments: {}, policies, roles })
  return { adapter, engine: new IamEngine({ adapter }) }
}

const snapshot = (policies: unknown[], roles: unknown[] = []) => ({ schemaVersion: 1, policies, roles }) as never

describe('admin.import validates the whole snapshot before writing', () => {
  it.each([
    ['policy', [goodPolicy('p1'), goodPolicy('p2'), { id: 'broken' }], [goodRole('r1')]],
    ['role', [goodPolicy('p1')], [goodRole('r1'), goodRole('r2'), { id: 'broken' }]],
  ])('a bad %s late in the list writes none of the earlier rows', async (_kind, policies, roles) => {
    const { adapter, engine } = engineWith([])
    await expect(engine.admin.import(snapshot(policies, roles))).rejects.toThrow('IAM_VALIDATION_FAILED')
    expect(await adapter.listPolicies()).toHaveLength(0)
    expect(await adapter.listRoles()).toHaveLength(0)
  })

  it('replace mode does not delete the existing set when the incoming set is invalid', async () => {
    const { adapter, engine } = engineWith([goodPolicy('existing')])
    await expect(engine.admin.import(snapshot([{ id: 'broken' }]), { mode: 'replace' })).rejects.toThrow()
    const remaining = await adapter.listPolicies()
    expect(remaining.map((p) => p.id)).toEqual(['existing'])
  })

  // SECURITY: the adapter stores a copy, which holds only an object's own enumerable data. Checked as given, a condition
  // written as a class passed and was stored as `{}`, after replace mode had deleted the stored rows.
  it('replace mode refuses a row whose copy would lose its condition, before it deletes anything', async () => {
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
    const { adapter, engine } = engineWith([goodPolicy('existing')])
    const incoming = goodPolicy('incoming')
    const lossy = {
      ...incoming,
      rules: incoming.rules.map((rule) => ({ ...rule, conditions: { all: [new OwnerOnly()] } })),
    }
    await expect(engine.admin.import(snapshot([lossy]), { mode: 'replace' })).rejects.toThrow('IAM_VALIDATION_FAILED')
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['existing'])
  })

  // 6.0.0 threw the runtime's own error for these from the adapter's save, after replace mode had deleted the stored rows.
  it.each<[string, () => unknown]>([
    [
      'a bigint in metadata, which JSON cannot write',
      () => {
        const incoming = goodPolicy('incoming')
        return { ...incoming, rules: incoming.rules.map((rule) => ({ ...rule, metadata: { n: 1n } })) }
      },
    ],
    ['no copy, being a Proxy', () => new Proxy(goodPolicy('incoming'), {})],
  ])('replace mode refuses a row with %s, before it deletes anything', async (_label, incoming) => {
    const { adapter, engine } = engineWith([goodPolicy('existing')])
    const err = await engine.admin.import(snapshot([incoming()]), { mode: 'replace' }).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['existing'])
  })

  it('a valid snapshot still applies in full', async () => {
    const { adapter, engine } = engineWith([])
    const incoming = snapshot([goodPolicy('p1'), goodPolicy('p2')], [goodRole('r1'), goodRole('r2')])
    expect(await engine.admin.import(incoming)).toMatchObject({ policiesAdded: 2, rolesAdded: 2 })
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['p1', 'p2'])
    expect((await adapter.listRoles()).map((r) => r.id)).toEqual(['r1', 'r2'])
  })

  it('replace mode leaves exactly the incoming rows', async () => {
    const ids = ['drop-1', 'keep-1', 'drop-2', 'keep-2', 'keep-3', 'drop-3']
    const kept = ids.filter((id) => id.startsWith('keep'))
    const { adapter, engine } = engineWith(ids.map(goodPolicy), ids.map(goodRole))
    const result = await engine.admin.import(snapshot(kept.map(goodPolicy), kept.map(goodRole)), { mode: 'replace' })
    expect(result).toEqual({ policiesAdded: 3, policiesDeleted: 3, rolesAdded: 3, rolesDeleted: 3 })
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(kept)
    expect((await adapter.listRoles()).map((r) => r.id)).toEqual(kept)
  })

  it.each([
    ['policies', snapshot({} as never)],
    ['roles', snapshot([], {} as never)],
  ])('rejects a non-array %s field before touching the adapter', async (field, bad) => {
    const { adapter, engine } = engineWith([goodPolicy('existing')])
    const err = await engine.admin.import(bad, { mode: 'replace' }).then(
      () => {
        throw new Error('expected import() to throw')
      },
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_ENGINE_SNAPSHOT_FIELD_INVALID')).toBe(true)
    expect(
      metaOf(err as IamError<'IAM_ENGINE_SNAPSHOT_FIELD_INVALID'>, 'IAM_ENGINE_SNAPSHOT_FIELD_INVALID').field,
    ).toBe(field)
    expect(await adapter.listPolicies()).toHaveLength(1)
  })
})

// SECURITY: a store can fail partway through an import, on a lost connection or a timeout. Replace mode deleted first,
// and both modes saved a snapshot's allows before its denies, so a failure between them left the store allowing what
// neither the old rows nor the snapshot allow. The import now writes what can only take access away first, what can
// only add it last, and the rest in between. Under the default combine every applicable policy must allow, so an
// allow whose condition fails takes access away, and so does a role's permission, from whoever does not hold it.
describe('admin.import that fails partway leaves no wider allow', () => {
  type Row = AccessControl.IPolicy
  const rule = (
    effect: 'allow' | 'deny',
    actions: string[],
    resources: string[],
    conditions: AccessControl.IConditionGroup = { all: [] },
  ) => ({
    actions,
    conditions,
    effect,
    id: `${effect}-${actions.join('-')}-${resources.join('-')}`,
    priority: 1,
    resources,
  })
  /** Allows deleting a post to a subject whose level is 5 or more, and so, where it applies, denies everyone else. */
  const gate = (id: string) =>
    policy(id, [
      rule('allow', ['delete'], ['post'], { all: [{ field: 'subject.attributes.level', operator: 'gte', value: 5 }] }),
    ])
  const policy = (id: string, rules: AccessControl.IRule[], roles?: string[]): Row => ({
    algorithm: 'deny-overrides',
    id,
    name: id,
    rules,
    ...(roles === undefined ? {} : { targets: { roles } }),
  })
  const role = (id: string, permissions: [string, string][] = [], inherits?: string[]): AccessControl.IRole => ({
    id,
    name: id,
    permissions: permissions.map(([action, resource]) => ({ action, resource })),
    ...(inherits === undefined ? {} : { inherits }),
  })

  /** Fails the `failAt`-th write, as a store does when its connection drops. */
  class FailsOnWrite extends IamMemoryAdapter {
    failAt = Number.POSITIVE_INFINITY
    writes = 0
    /** Makes the next list of policies or roles throw, as a store with a row it cannot read does. */
    unreadableNext: 'policies' | 'roles' | undefined
    override async listPolicies(...args: Parameters<IamMemoryAdapter['listPolicies']>) {
      if (this.unreadableNext === 'policies') {
        this.unreadableNext = undefined
        throwIamError('IAM_UNREADABLE_POLICY', { adapter: 'memory', detail: 'a row it cannot read', policyId: 'p' })
      }
      return super.listPolicies(...args)
    }
    override async listRoles(...args: Parameters<IamMemoryAdapter['listRoles']>) {
      if (this.unreadableNext === 'roles') {
        this.unreadableNext = undefined
        throwIamError('IAM_UNREADABLE_ROLE', { adapter: 'memory', detail: 'a row it cannot read', roleId: 'r' })
      }
      return super.listRoles(...args)
    }
    private _write(): void {
      this.writes++
      if (this.writes === this.failAt) throw new Error('connection lost')
    }
    override async savePolicy(...args: Parameters<IamMemoryAdapter['savePolicy']>) {
      this._write()
      return super.savePolicy(...args)
    }
    override async saveRole(...args: Parameters<IamMemoryAdapter['saveRole']>) {
      this._write()
      return super.saveRole(...args)
    }
    override async deletePolicy(id: string) {
      this._write()
      return super.deletePolicy(id)
    }
    override async deleteRole(id: string) {
      this._write()
      return super.deleteRole(id)
    }
  }

  const SUBJECTS = ['alice', 'bob', 'carol']
  const ACTIONS = ['read', 'write', 'delete']
  const RESOURCES = ['post', 'secret']
  /** Every check of the grid the store allows, each on an engine of its own, so nothing is cached. */
  async function allowed(adapter: FailsOnWrite, policyCombine?: 'first-applicable'): Promise<Set<string>> {
    adapter.failAt = Number.POSITIVE_INFINITY
    const engine = new IamEngine(
      policyCombine === undefined
        ? { adapter, cacheTTL: 0, mode: 'production' }
        : { adapter, cacheTTL: 0, mode: 'development', policyCombine },
    )
    const out = new Set<string>()
    for (const subject of SUBJECTS) {
      for (const action of ACTIONS) {
        for (const type of RESOURCES) {
          if (await engine.can(subject, action, { attributes: {}, type })) out.add(`${subject} ${action} ${type}`)
        }
      }
    }
    return out
  }

  interface IScenario {
    readonly mode: 'merge' | 'replace'
    readonly policies: Row[]
    readonly roles: AccessControl.IRole[]
    readonly assignments: Record<string, string[]>
    readonly attributes?: Record<string, { level: number }>
    readonly snapshot: { policies: Row[]; roles: AccessControl.IRole[] }
    /** The list the import cannot read when it plans its writes. */
    readonly unreadable?: 'policies' | 'roles'
    /** The importing engine's combine, which the checks use too. */
    readonly policyCombine?: 'first-applicable'
  }
  const SCENARIOS: [name: string, scenario: IScenario][] = [
    [
      "merge: the snapshot's allow-all before its deny",
      {
        assignments: { alice: ['member'], bob: ['member'] },
        mode: 'merge',
        policies: [],
        roles: [role('member', [['read', 'post']])],
        snapshot: {
          policies: [
            policy('allow-all', [rule('allow', ['*'], ['*'])]),
            policy('deny-delete', [rule('deny', ['delete'], ['*'])], ['member']),
          ],
          roles: [role('member', [['read', 'post']])],
        },
      },
    ],
    [
      'replace: a deny kept under another id',
      {
        assignments: { bob: ['member'] },
        mode: 'replace',
        policies: [
          policy('deny-delete-old', [rule('deny', ['delete'], ['*'])], ['member']),
          policy('allow-all', [rule('allow', ['*'], ['*'])]),
        ],
        roles: [role('member')],
        snapshot: {
          policies: [
            policy('allow-all', [rule('allow', ['*'], ['*'])]),
            policy('deny-delete-new', [rule('deny', ['delete'], ['*'])], ['member']),
          ],
          roles: [role('member')],
        },
      },
    ],
    [
      'replace: a stale deny stored before a stale allow',
      {
        assignments: { bob: ['member'] },
        mode: 'replace',
        policies: [
          policy('deny-extra', [rule('deny', ['delete'], ['*'])], ['member']),
          policy('allow-extra', [rule('allow', ['delete'], ['post'])]),
          policy('base', [rule('allow', ['read'], ['post'])]),
        ],
        roles: [role('member')],
        snapshot: { policies: [policy('base', [rule('allow', ['read'], ['post'])])], roles: [role('member')] },
      },
    ],
    [
      'replace: a stale role and the stale deny that bounds it',
      {
        assignments: { bob: ['temp'] },
        mode: 'replace',
        policies: [
          policy('deny-temp', [rule('deny', ['delete'], ['secret'])], ['temp']),
          policy('base', [rule('allow', ['read'], ['post'])]),
        ],
        roles: [role('temp', [['delete', '*']]), role('member')],
        snapshot: { policies: [policy('base', [rule('allow', ['read'], ['post'])])], roles: [role('member')] },
      },
    ],
    [
      'replace: a stale allow that a role the import writes would reach',
      {
        assignments: { alice: ['member'] },
        mode: 'replace',
        policies: [policy('allow-extra', [rule('allow', ['delete'], ['post'])], ['editor'])],
        roles: [role('member'), role('editor')],
        snapshot: { policies: [], roles: [role('member', [], ['editor']), role('editor')] },
      },
    ],
    [
      'merge: an allow whose condition fails, after an allow-all',
      {
        assignments: { bob: ['member'] },
        attributes: { alice: { level: 7 }, bob: { level: 1 } },
        mode: 'merge',
        policies: [],
        roles: [role('member')],
        snapshot: {
          policies: [policy('allow-all', [rule('allow', ['*'], ['*'])]), gate('gate')],
          roles: [role('member')],
        },
      },
    ],
    [
      'replace: a stale allow whose condition fails, while the deny that replaces it is written',
      {
        assignments: { bob: ['member'] },
        attributes: { bob: { level: 1 } },
        mode: 'replace',
        policies: [gate('gate'), policy('allow-all', [rule('allow', ['*'], ['*'])])],
        roles: [role('member')],
        snapshot: {
          policies: [
            policy('allow-all', [rule('allow', ['*'], ['*'])]),
            policy('deny-delete', [rule('deny', ['delete'], ['*'])], ['member']),
          ],
          roles: [role('member')],
        },
      },
    ],
    [
      'merge: an allow-all before the role whose permission bounds it for everyone else',
      {
        assignments: { bob: ['editor'] },
        mode: 'merge',
        policies: [],
        roles: [role('editor')],
        snapshot: {
          policies: [policy('allow-all', [rule('allow', ['*'], ['*'])])],
          roles: [role('editor', [['delete', 'post']])],
        },
      },
    ],
    [
      'merge: a deny moved between two policies the snapshot rewrites, the one that keeps its denies listed last',
      {
        assignments: {},
        mode: 'merge',
        policies: [
          policy('p', [rule('allow', ['*'], ['*']), rule('deny', ['delete'], ['secret'])]),
          policy('q', [rule('allow', ['read'], ['post']), rule('deny', ['delete'], ['post'])]),
        ],
        roles: [],
        snapshot: {
          policies: [
            policy('p', [rule('allow', ['*'], ['*'])]),
            policy('q', [
              rule('allow', ['read'], ['post']),
              rule('deny', ['delete'], ['post']),
              rule('deny', ['delete'], ['secret']),
            ]),
          ],
          roles: [],
        },
      },
    ],
    [
      'merge, with the stored roles unreadable: a role that gains a permission, and the deny that limits it',
      {
        assignments: { alice: ['member'], bob: ['member'] },
        mode: 'merge',
        policies: [],
        roles: [role('member', [['read', 'post']])],
        snapshot: {
          policies: [policy('n', [rule('deny', ['delete'], ['secret'])])],
          roles: [
            role('member', [
              ['read', 'post'],
              ['delete', '*'],
            ]),
          ],
        },
        unreadable: 'roles',
      },
    ],
    [
      'replace: a deny moved out of a policy the snapshot keeps under its id',
      {
        assignments: { bob: ['member'] },
        mode: 'replace',
        policies: [policy('main', [rule('allow', ['*'], ['*']), rule('deny', ['delete'], ['*'])], ['member'])],
        roles: [role('member')],
        snapshot: {
          policies: [
            policy('main', [rule('allow', ['*'], ['*'])], ['member']),
            policy('deny-delete', [rule('deny', ['delete'], ['*'])], ['member']),
          ],
          roles: [role('member')],
        },
      },
    ],
    [
      // The two versions of `main` differ only in a condition, so a plan that reads them as alike writes the new one
      // first, as a row saved as it is stored.
      'merge: a conditional deny loosened, listed before the deny that takes its place',
      {
        assignments: {},
        attributes: { alice: { level: 7 }, bob: { level: 1 } },
        mode: 'merge',
        policies: [
          policy('main', [
            rule('allow', ['*'], ['*']),
            rule('deny', ['delete'], ['*'], { all: [{ field: 'subject.attributes.level', operator: 'lt', value: 5 }] }),
          ]),
        ],
        roles: [],
        snapshot: {
          policies: [
            policy('main', [
              rule('allow', ['*'], ['*']),
              rule('deny', ['delete'], ['*'], {
                all: [{ field: 'subject.attributes.level', operator: 'lt', value: 1 }],
              }),
            ]),
            policy('deny-secret', [rule('deny', ['delete'], ['secret'])]),
          ],
          roles: [],
        },
      },
    ],
    [
      // The two versions of `member` differ only in `inherits`, so a plan that reads them as alike writes the new one
      // first, ahead of the policy save that limits what `editor` grants.
      'merge: a role that gains a parent, and the policy save that limits what the parent grants',
      {
        assignments: { bob: ['member'], carol: ['editor'] },
        mode: 'merge',
        policies: [policy('p', [rule('allow', ['read'], ['post'])])],
        roles: [role('member', [['read', 'post']]), role('editor', [['delete', '*']])],
        snapshot: {
          policies: [policy('p', [rule('allow', ['read'], ['post']), rule('deny', ['delete'], ['secret'])])],
          roles: [role('member', [['read', 'post']], ['editor'])],
        },
      },
    ],
  ]

  const seed = ({ assignments, attributes, policies, roles }: IScenario) =>
    new FailsOnWrite({
      assignments: structuredClone(assignments),
      attributes: structuredClone(attributes ?? {}),
      policies: structuredClone(policies),
      roles: structuredClone(roles),
    })
  const run = (adapter: FailsOnWrite, { mode, policyCombine, snapshot, unreadable }: IScenario) => {
    adapter.unreadableNext = unreadable
    const config = policyCombine === undefined ? {} : { mode: 'development' as const, policyCombine }
    return new IamEngine({ adapter, cacheTTL: 0, ...config }).admin.import(
      { exportedAt: '', schemaVersion: 1, ...structuredClone(snapshot) } as never,
      { mode },
    )
  }

  /** Each check that a store the import stopped at some write allows, and neither the old rows nor the snapshot do. */
  async function widerPrefixes(scenario: IScenario): Promise<string[]> {
    const before = await allowed(seed(scenario), scenario.policyCombine)
    const whole = seed(scenario)
    await run(whole, scenario)
    const after = await allowed(whole, scenario.policyCombine)
    const total = whole.writes
    const wider: string[] = []
    for (let n = 1; n <= total; n++) {
      const adapter = seed(scenario)
      adapter.failAt = n
      await expect(run(adapter, scenario)).rejects.toThrow('connection lost')
      for (const check of await allowed(adapter, scenario.policyCombine)) {
        if (!before.has(check) && !after.has(check)) wider.push(`write ${n} failed: ${check}`)
      }
    }
    return wider
  }

  it.each(SCENARIOS)('%s: no prefix allows what neither side allows', async (_name, scenario) => {
    expect(await widerPrefixes(scenario)).toEqual([])
  })

  // SECURITY: under first-applicable a stored policy out of the snapshot's order is deleted and saved again, and between
  // the two the synthetic RBAC policy and every later allow decide what it denied. No order of the writes avoids it, so
  // outside a transaction such an import is refused before any write.
  describe('under first-applicable, a replace import that would move stored policies', () => {
    const denyFirst = policy('q1', [rule('deny', ['delete'], ['secret']), rule('allow', ['read'], ['post'])])
    const allowAfter = policy('q2', [rule('allow', ['delete'], ['*']), rule('deny', ['write'], ['secret'])])
    const other = policy('z', [rule('allow', ['read'], ['secret'])])
    const MOVES: [string, Row[], Row[], AccessControl.IRole[], string][] = [
      // Deleting q1 first left q2 deciding `delete secret`.
      [
        'two policies that both allow and deny',
        [denyFirst, allowAfter, other],
        [other, denyFirst, allowAfter],
        [],
        'q1',
      ],
      // Either delete comes first, and with `d` gone the role decides `delete secret`.
      [
        'a deny moved behind a policy it has nothing to do with, over a role that grants what it denies',
        [policy('d', [rule('deny', ['delete'], ['secret'])]), policy('x', [rule('allow', ['read'], ['post'])])],
        [policy('x', [rule('allow', ['read'], ['post'])]), policy('d', [rule('deny', ['delete'], ['secret'])])],
        [role('member', [['delete', '*']])],
        'd',
      ],
    ]
    const scenarioOf = (stored: Row[], brought: Row[], roles: AccessControl.IRole[]): IScenario => ({
      assignments: { alice: ['member'], bob: ['member'] },
      mode: 'replace',
      policies: stored,
      policyCombine: 'first-applicable',
      roles: roles.length === 0 ? [role('member')] : roles,
      snapshot: { policies: brought, roles: roles.length === 0 ? [role('member')] : roles },
    })

    it.each(MOVES)('%s: refused before any write', async (_name, stored, brought, roles, first) => {
      const scenario = scenarioOf(stored, brought, roles)
      const adapter = seed(scenario)
      const err = await run(adapter, scenario).then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION') && err.meta).toEqual({
        place: `policies[${brought.findIndex((p) => p.id === first)}]`,
        policyId: first,
      })
      expect([adapter.writes, (await adapter.listPolicies()).map((p) => p.id)]).toEqual([0, stored.map((p) => p.id)])
    })

    // The same policies in another order: an import that needs no move runs, and no failure in it allows more.
    it('over stored orders drawn at random, refused before any write or no prefix allows what neither side allows', async () => {
      const TEMPLATES = [
        (id: string) => policy(id, [rule('deny', ['delete'], ['*'])]),
        (id: string) => policy(id, [rule('deny', ['*'], ['secret'])]),
        (id: string) => policy(id, [rule('allow', ['*'], ['*'])]),
        (id: string) => policy(id, [rule('allow', ['read'], ['post'])]),
        (id: string) => gate(id),
        (id: string) => policy(id, [rule('allow', ['read', 'delete'], ['*']), rule('deny', ['delete'], ['secret'])]),
        (id: string) => policy(id, [rule('deny', ['read'], ['post']), rule('allow', ['*'], ['secret'])]),
      ]
      let seedNo = 7
      const next = () => {
        seedNo = (seedNo * 1103515245 + 12345) % 2147483648
        return seedNo / 2147483648
      }
      const shuffled = <T>(rows: T[]) =>
        rows
          .map((row) => [next(), row] as const)
          .sort((a, b) => a[0] - b[0])
          .map(([, row]) => row)
      const failures: string[] = []
      let ran = 0
      for (let n = 0; n < 60; n++) {
        const rows = ['p1', 'p2', 'p3'].map((id) =>
          (TEMPLATES[Math.floor(next() * TEMPLATES.length)] as (id: string) => Row)(id),
        )
        // Every fourth case keeps the stored order, so some imports run.
        const stored = shuffled(rows)
        const scenario = scenarioOf(stored, n % 4 === 0 ? stored : shuffled(rows), [role('member', [['delete', '*']])])
        const probe = seed(scenario)
        const refused = await run(probe, scenario).then(
          () => false,
          (e: unknown) => hasIamErrorCode(e, 'IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION'),
        )
        if (refused) {
          if (probe.writes !== 0) failures.push(`case ${n}: refused after ${probe.writes} writes`)
          continue
        }
        ran++
        const wider = await widerPrefixes(scenario)
        if (wider.length > 0) failures.push(`case ${n}: ${wider.join('; ')}`)
      }
      expect(failures).toEqual([])
      expect(ran).toBeGreaterThan(10)
    }, 60_000)
  })

  // Every write can only take access away, can only add it, or both. Run first, the first kind leaves a store that
  // allows no more than the old rows; run last, the second leaves one that allows no more than the snapshot. So the
  // order holds whenever at most one write is of the third kind, whichever rows the snapshot and the store hold.
  describe('over stores and snapshots drawn at random', () => {
    type Votes = 'none' | 'deny' | 'allow' | 'both'
    const TEMPLATES: [votes: Votes, make: (id: string) => Row][] = [
      ['deny', (id) => policy(id, [rule('deny', ['delete'], ['*'])], ['member'])],
      ['deny', (id) => policy(id, [rule('deny', ['*'], ['secret'])])],
      ['allow', (id) => policy(id, [rule('allow', ['*'], ['*'])])],
      ['allow', (id) => policy(id, [rule('allow', ['read'], ['post'])])],
      ['both', (id) => gate(id)],
      ['both', (id) => policy(id, [rule('allow', ['read', 'delete'], ['*']), rule('deny', ['delete'], ['secret'])])],
    ]
    /** Which way replacing `removed` with `added` can move what the store allows, from what each can vote. */
    const shift = (removed: Votes, added: Votes) => {
      const narrows = removed === 'allow' || added === 'deny' || removed === 'both' || added === 'both'
      const widens = removed === 'deny' || added === 'allow' || removed === 'both' || added === 'both'
      return narrows && widens ? 'both' : 'one way'
    }
    // mulberry32, so a failure names a seed that reproduces it.
    const random = (seed: number) => () => {
      seed = (seed + 0x6d2b79f5) | 0
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296
    }
    const IDS = ['p1', 'p2', 'p3', 'p4']
    const votesAt = (template: number): Votes => (TEMPLATES[template] as (typeof TEMPLATES)[number])[0]
    const makeAt = (template: number) => (TEMPLATES[template] as (typeof TEMPLATES)[number])[1]
    const CASES = Array.from({ length: 240 }, (_, n) => n + 1)

    it('no prefix allows what neither side allows, when at most one write goes both ways', async () => {
      let checked = 0
      const failures: string[] = []
      for (const seedNo of CASES) {
        const next = random(seedNo)
        const pick = () => (next() < 0.35 ? undefined : Math.floor(next() * TEMPLATES.length))
        const stored = IDS.map(pick)
        const brought = IDS.map(pick)
        const mode = next() < 0.5 ? 'merge' : 'replace'
        let bothWays = 0
        IDS.forEach((_id, i) => {
          const was = stored[i]
          const will = brought[i]
          if (will !== undefined) {
            if (was !== will)
              bothWays += shift(was === undefined ? 'none' : votesAt(was), votesAt(will)) === 'both' ? 1 : 0
          } else if (was !== undefined && mode === 'replace') {
            bothWays += shift(votesAt(was), 'none') === 'both' ? 1 : 0
          }
        })
        if (bothWays > 1) continue
        checked++
        const rows = (picked: (number | undefined)[]) =>
          IDS.flatMap((id, i) => {
            const template = picked[i]
            return template === undefined ? [] : [makeAt(template)(id)]
          })
        const member = role('member', [['read', 'post']])
        const wider = await widerPrefixes({
          assignments: { alice: ['member'], bob: ['member'] },
          attributes: { alice: { level: 7 }, bob: { level: 1 }, carol: { level: 9 } },
          mode,
          policies: rows(stored),
          roles: [member],
          snapshot: { policies: rows(brought), roles: [member] },
        })
        if (wider.length > 0) failures.push(`seed ${seedNo} (${mode}): ${wider.join('; ')}`)
      }
      expect(failures).toEqual([])
      expect(checked).toBeGreaterThan(100)
    }, 60_000)

    // A merge goes on over stored roles it cannot read: it plans every role save as one that can both grant and take
    // away, whatever was stored, and only a role saved as it was stored, which changes nothing, would go earlier.
    it('with the stored roles unreadable, in merge mode, no prefix allows what neither side allows, when at most one write goes both ways', async () => {
      let checked = 0
      const failures: string[] = []
      const ROLES = [
        role('member', [['read', 'post']]),
        role('member', [
          ['read', 'post'],
          ['delete', 'post'],
        ]),
        role('member', []),
      ]
      for (const seedNo of CASES) {
        const next = random(10_000 + seedNo)
        const pick = () => (next() < 0.35 ? undefined : Math.floor(next() * TEMPLATES.length))
        const stored = IDS.map(pick)
        const brought = IDS.map(pick)
        const member = ROLES[Math.floor(next() * ROLES.length)] as AccessControl.IRole
        // The snapshot lists its rows in an order of its own, since writes of one step keep it.
        const order = IDS.map((_id, i) => [next(), i] as const)
          .sort((a, b) => a[0] - b[0])
          .map(([, i]) => i)
        let bothWays = member === ROLES[0] ? 0 : 1
        IDS.forEach((_id, i) => {
          const was = stored[i]
          const will = brought[i]
          if (will !== undefined && was !== will)
            bothWays += shift(was === undefined ? 'none' : votesAt(was), votesAt(will)) === 'both' ? 1 : 0
        })
        if (bothWays > 1) continue
        checked++
        const rows = (picked: (number | undefined)[], ids: number[]) =>
          ids.flatMap((i) => {
            const template = picked[i]
            return template === undefined ? [] : [makeAt(template)(IDS[i] as string)]
          })
        const wider = await widerPrefixes({
          assignments: { alice: ['member'], bob: ['member'] },
          attributes: { alice: { level: 7 }, bob: { level: 1 }, carol: { level: 9 } },
          mode: 'merge',
          policies: rows(stored, [0, 1, 2, 3]),
          roles: [ROLES[0] as AccessControl.IRole],
          snapshot: { policies: rows(brought, order), roles: [member] },
          unreadable: 'roles',
        })
        if (wider.length > 0) failures.push(`seed ${seedNo}: ${wider.join('; ')}`)
      }
      expect(failures).toEqual([])
      expect(checked).toBeGreaterThan(80)
    }, 60_000)
  })

  // 6.0.0 wrote the snapshot in its own order, so of two rows with one id the last one stayed. The plan reorders the
  // writes, so each id is written once, as its last row: a deny listed after an allow of its id is not lost.
  it.each(['merge', 'replace'] as const)('in %s mode, of two rows with one id the last one stays', async (mode) => {
    const denyDelete = (id: string) => policy(id, [rule('deny', ['delete'], ['*'])])
    const allowAll = (id: string) => policy(id, [rule('allow', ['*'], ['*'])])
    const events: string[] = []
    const adapter = new IamMemoryAdapter({
      assignments: { bob: ['member'] },
      policies: [denyDelete('p')],
      roles: [role('member'), role('r', [['read', 'post']])],
    })
    const engine = new IamEngine({
      adapter,
      cacheTTL: 0,
      hooks: {
        onMutation: (e) => {
          events.push(`${e.type} ${'policyId' in e ? e.policyId : 'roleId' in e ? e.roleId : ''}`)
        },
      },
    })
    const result = await engine.admin.import(
      {
        exportedAt: '',
        policies: [allowAll('p'), denyDelete('p'), allowAll('q'), denyDelete('q')],
        roles: [role('member'), role('r', [['delete', '*']]), role('r', [['read', 'post']])],
        schemaVersion: 1,
      } as never,
      { mode },
    )
    expect((await adapter.getPolicy('p'))?.rules.map((r) => r.effect)).toEqual(['deny'])
    expect((await adapter.getPolicy('q'))?.rules.map((r) => r.effect)).toEqual(['deny'])
    expect((await adapter.getRole('r'))?.permissions).toEqual([{ action: 'read', resource: 'post' }])
    expect(await engine.can('bob', 'delete', { attributes: {}, type: 'post' })).toBe(false)
    // Counted and reported once per id; 6.0.0 counted every row.
    expect(result).toEqual({ policiesAdded: 2, policiesDeleted: 0, rolesAdded: 2, rolesDeleted: 0 })
    expect(
      events.filter((e) => e.endsWith('.saved p') || e.endsWith('.saved q') || e.endsWith('.saved r')),
    ).toHaveLength(3)
  })

  // Replace mode deletes what it lists, so a list it cannot read stops it before any write, as in 6.0.0. Both modes plan
  // their policy writes from the stored policies, and without them no order keeps a failure partway from dropping a
  // deny before what takes its place lands, so stored policies it cannot read stop a merge too. 6.0.0 merged on.
  it.each([
    ['replace', 'policies'],
    ['replace', 'roles'],
    ['merge', 'policies'],
  ] as const)(
    'in %s mode, stored %s it cannot read stop it before any write, with what the adapter could not read',
    async (mode, which) => {
      const adapter = new FailsOnWrite({
        policies: [policy('p', [rule('deny', ['delete'], ['*'])])],
        roles: [role('member')],
      })
      adapter.unreadableNext = which
      const err = await new IamEngine({ adapter, cacheTTL: 0 }).admin
        .import(
          {
            exportedAt: '',
            policies: [policy('g', [rule('allow', ['*'], ['*'])])],
            roles: [role('member')],
            schemaVersion: 1,
          } as never,
          { mode },
        )
        .then(
          () => undefined,
          (e: unknown) => e,
        )
      if (which === 'policies') {
        expect(metaOf(err as IamError<'IAM_UNREADABLE_POLICY'>, 'IAM_UNREADABLE_POLICY')).toEqual({
          adapter: 'memory',
          detail: 'a row it cannot read',
          policyId: 'p',
        })
      } else {
        expect(metaOf(err as IamError<'IAM_UNREADABLE_ROLE'>, 'IAM_UNREADABLE_ROLE')).toEqual({
          adapter: 'memory',
          detail: 'a row it cannot read',
          roleId: 'r',
        })
      }
      expect(adapter.writes).toBe(0)
    },
  )

  // The way out of that stop: a single write does not need the stored rows to be readable, so an admin repairs the row,
  // or deletes it, and imports again. A row stays unreadable here until it is written over or deleted.
  class BrokenRows extends IamMemoryAdapter {
    readonly broken = new Set<string>()
    override async listPolicies(...args: Parameters<IamMemoryAdapter['listPolicies']>) {
      const rows = await super.listPolicies(...args)
      const bad = rows.find((p) => this.broken.has(`policy ${p.id}`))
      if (bad) throwIamError('IAM_UNREADABLE_POLICY', { adapter: 'memory', detail: 'broken', policyId: bad.id })
      return rows
    }
    override async listRoles(...args: Parameters<IamMemoryAdapter['listRoles']>) {
      const rows = await super.listRoles(...args)
      const bad = rows.find((r) => this.broken.has(`role ${r.id}`))
      if (bad) throwIamError('IAM_UNREADABLE_ROLE', { adapter: 'memory', detail: 'broken', roleId: bad.id })
      return rows
    }
    override async savePolicy(...args: Parameters<IamMemoryAdapter['savePolicy']>) {
      this.broken.delete(`policy ${args[0].id}`)
      return super.savePolicy(...args)
    }
    override async deletePolicy(id: string) {
      this.broken.delete(`policy ${id}`)
      return super.deletePolicy(id)
    }
    override async saveRole(...args: Parameters<IamMemoryAdapter['saveRole']>) {
      this.broken.delete(`role ${args[0].id}`)
      return super.saveRole(...args)
    }
    override async deleteRole(id: string) {
      this.broken.delete(`role ${id}`)
      return super.deleteRole(id)
    }
  }
  const brokenStore = () => {
    const adapter = new BrokenRows({
      policies: [policy('p', [rule('deny', ['delete'], ['*'])]), policy('g', [rule('allow', ['*'], ['*'])])],
      roles: [role('member', [['read', 'post']])],
    })
    adapter.broken.add('policy p')
    return { adapter, engine: new IamEngine({ adapter, cacheTTL: 0 }) }
  }
  const mergeIn = (engine: IamEngine, policies: Row[], roles: AccessControl.IRole[] = []) =>
    engine.admin.import({ exportedAt: '', policies, roles, schemaVersion: 1 } as never, { mode: 'merge' })

  it.each(['savePolicy', 'deletePolicy'] as const)(
    'while a stored policy cannot be read, admin.%s still works, and the merge it stopped goes through after',
    async (repair) => {
      const { adapter, engine } = brokenStore()
      const snapshot = [policy('q', [rule('deny', ['read'], ['secret'])])]
      await expect(mergeIn(engine, snapshot)).rejects.toSatisfy((e: unknown) =>
        hasIamErrorCode(e, 'IAM_UNREADABLE_POLICY'),
      )
      expect(await adapter.getPolicy('q')).toBeNull()
      if (repair === 'savePolicy') await engine.admin.savePolicy(policy('p', [rule('deny', ['delete'], ['*'])]))
      else await engine.admin.deletePolicy('p')
      expect(await mergeIn(engine, snapshot)).toMatchObject({ policiesAdded: 1 })
      expect(await adapter.getPolicy('q')).not.toBeNull()
    },
  )

  it.each(['saveRole', 'deleteRole', 'import'] as const)(
    'while a stored role cannot be read, admin.%s still works',
    async (repair) => {
      const adapter = new BrokenRows({ roles: [role('member', [['read', 'post']]), role('r')] })
      adapter.broken.add('role r')
      const engine = new IamEngine({ adapter, cacheTTL: 0 })
      if (repair === 'saveRole') await engine.admin.saveRole(role('r', [['read', 'post']]))
      else if (repair === 'deleteRole') await engine.admin.deleteRole('r')
      else await mergeIn(engine, [], [role('r', [['read', 'post']])])
      expect((await adapter.listRoles()).map((r) => r.id).sort()).toEqual(
        repair === 'deleteRole' ? ['member'] : ['member', 'r'],
      )
    },
  )

  // Under `first-applicable` the order of the policy list decides, and the memory adapter lists rows in the order they
  // were written. So there the import keeps the snapshot's order, and a check decides as the snapshot's order says.
  it.each([
    ['first-applicable', ['allow-all', 'deny-delete', 'gate'], true],
    ['and', ['deny-delete', 'gate', 'allow-all'], false],
  ] as const)('under %s, the policies are saved in the order %j', async (policyCombine, order, bobDeletes) => {
    const adapter = new IamMemoryAdapter({ assignments: { bob: ['member'] }, roles: [role('member')] })
    const engine = new IamEngine({ adapter, cacheTTL: 0, mode: 'development', policyCombine })
    await engine.admin.import(
      {
        exportedAt: '',
        policies: [
          policy('allow-all', [rule('allow', ['*'], ['*'])]),
          policy('deny-delete', [rule('deny', ['delete'], ['*'])]),
          gate('gate'),
        ],
        roles: [role('member')],
        schemaVersion: 1,
      } as never,
      { mode: 'merge' },
    )
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(order)
    expect(await engine.can('bob', 'delete', { attributes: {}, type: 'post' })).toBe(bobDeletes)
  })

  // SECURITY: a save over a stored policy keeps its place. A promotion from staging, which writes `deny-drafts` before
  // `staff`, into a prod that wrote them the other way round left prod allowing what staging denies.
  describe('in the snapshot order', () => {
    const staff = policy('staff', [rule('allow', ['*'], ['*'])])
    const denyDrafts = policy('deny-drafts', [rule('deny', ['*'], ['draft'])])
    const prod = (first: Row[]) => {
      const adapter = new IamMemoryAdapter({
        assignments: { bob: ['member'] },
        policies: first,
        roles: [role('member')],
      })
      return { adapter, ids: async () => (await adapter.listPolicies()).map((p) => p.id) }
    }
    const staging = (policies: Row[]) =>
      ({ exportedAt: '', policies, roles: [role('member')], schemaVersion: 1 }) as never
    const readsDraft = (adapter: IamMemoryAdapter) =>
      new IamEngine({ adapter, cacheTTL: 0, mode: 'development', policyCombine: 'first-applicable' }).can(
        'bob',
        'read',
        { attributes: {}, type: 'draft' },
      )
    /**
     * An engine over `adapter` whose `withTransaction(tx)` writes to the store `tx`, which stands for the transaction:
     * the test reads `tx` as what a commit keeps, and `adapter` as what a rollback leaves.
     */
    const transactional = (
      adapter: IamMemoryAdapter,
      config: Partial<IamEngineTypes.IConfig<string, string, string, string, 'development'>> = {},
    ) => {
      Object.assign(adapter, { withClient: (client: unknown) => client })
      return new IamEngine({ adapter, cacheTTL: 0, mode: 'development', ...config })
    }
    const FIRST_APPLICABLE = { mode: 'development', policyCombine: 'first-applicable' } as const

    it('replace mode under first-applicable moves a stored policy to its place in the snapshot, in a transaction', async () => {
      const { adapter } = prod([staff, denyDrafts])
      expect(await readsDraft(adapter)).toBe(true)
      const tx = prod([staff, denyDrafts])
      const result = await transactional(adapter, FIRST_APPLICABLE)
        .withTransaction(tx.adapter)
        .admin.import(staging([denyDrafts, staff]), { mode: 'replace' })
      expect([await tx.ids(), await readsDraft(tx.adapter), result.policiesDeleted]).toEqual([
        ['deny-drafts', 'staff'],
        false,
        0,
      ])
    })

    it('replace mode under first-applicable refuses the move outside a transaction, before any write', async () => {
      const { adapter, ids } = prod([staff, denyDrafts])
      const writes = [vi.spyOn(adapter, 'deletePolicy'), vi.spyOn(adapter, 'savePolicy'), vi.spyOn(adapter, 'saveRole')]
      const engine = new IamEngine({ adapter, cacheTTL: 0, ...FIRST_APPLICABLE })
      const err = await engine.admin.import(staging([denyDrafts, staff]), { mode: 'replace' }).then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION') && err.meta).toEqual({
        place: 'policies[1]',
        policyId: 'staff',
      })
      for (const write of writes) expect(write).not.toHaveBeenCalled()
      expect([await ids(), await readsDraft(adapter)]).toEqual([['staff', 'deny-drafts'], true])
      // CONTROL: one that keeps the stored order and adds a policy after it needs no move, and runs.
      const added = policy('added', [rule('deny', ['delete'], ['*'])])
      await engine.admin.import(staging([staff, denyDrafts, added]), { mode: 'replace' })
      expect(await ids()).toEqual(['staff', 'deny-drafts', 'added'])
    })

    // The rollback puts a moved policy back in its place, which no save after the delete could.
    it('in a transaction, a failure after a move passes the error on unchanged and leaves the store to the rollback', async () => {
      const { adapter, ids } = prod([staff, denyDrafts])
      const tx = prod([staff, denyDrafts])
      vi.spyOn(tx.adapter, 'savePolicy').mockRejectedValueOnce(new Error('connection lost'))
      const err = await transactional(adapter, FIRST_APPLICABLE)
        .withTransaction(tx.adapter)
        .admin.import(staging([denyDrafts, staff]), { mode: 'replace' })
        .then(
          () => undefined,
          (e: unknown) => e,
        )
      expect([err instanceof Error && err.message, await ids(), await readsDraft(adapter)]).toEqual([
        'connection lost',
        ['staff', 'deny-drafts'],
        true,
      ])
    })

    it('moves only what is out of place, and reports a move as a save', async () => {
      const a = policy('a', [rule('deny', ['delete'], ['*'])])
      const { adapter } = prod([a, staff, denyDrafts])
      const tx = prod([a, staff, denyDrafts])
      const deletes = vi.spyOn(tx.adapter, 'deletePolicy')
      const events: string[] = []
      const engine = transactional(adapter, {
        hooks: { onMutation: (e) => void events.push(`${e.type} ${'policyId' in e ? e.policyId : ''}`) },
        ...FIRST_APPLICABLE,
      })
      const bound = engine.withTransaction(tx.adapter)
      await bound.admin.import(staging([a, denyDrafts, staff]), { mode: 'replace' })
      // The events wait for the commit.
      await bound.pending.flush()
      expect(await tx.ids()).toEqual(['a', 'deny-drafts', 'staff'])
      expect(deletes.mock.calls.map(([id]) => id)).toEqual(['staff'])
      expect(events.filter((e) => e.startsWith('policy.'))).toEqual([
        'policy.saved a',
        'policy.saved deny-drafts',
        'policy.saved staff',
      ])
    })

    // Under the default combine the import writes what only denies first. A first-applicable engine reading the same
    // store then decides by that order, not the snapshot's. Under the default combine a move can let through what both
    // sides deny while the moved deny is gone, as `[deny, allow]` to `[allow, deny]` does, so it needs a transaction.
    it('keepOrder refuses a replace import that must move a policy, outside a transaction, before any write', async () => {
      const { adapter, ids } = prod([denyDrafts, staff])
      const writes = [vi.spyOn(adapter, 'deletePolicy'), vi.spyOn(adapter, 'savePolicy'), vi.spyOn(adapter, 'saveRole')]
      const err = await new IamEngine({ adapter, cacheTTL: 0 }).admin
        .import(staging([staff, denyDrafts]), { keepOrder: true, mode: 'replace' })
        .then(
          () => undefined,
          (e: unknown) => e,
        )
      expect(hasIamErrorCode(err, 'IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION') && err.meta).toEqual({
        place: 'policies[1]',
        policyId: 'deny-drafts',
      })
      for (const write of writes) expect(write).not.toHaveBeenCalled()
      expect(await ids()).toEqual(['deny-drafts', 'staff'])
    })

    // SECURITY: the safe order writes a new deny before a new allow. Listed the other way round, keepOrder would save
    // the allow first, and a failure between the two would let through what the snapshot denies.
    it('keepOrder refuses, outside a transaction, a new allow listed before a new deny, and keeps a list the safe order keeps', async () => {
      const fresh = prod([])
      const saves = vi.spyOn(fresh.adapter, 'savePolicy')
      const err = await new IamEngine({ adapter: fresh.adapter, cacheTTL: 0 }).admin
        .import(staging([staff, denyDrafts]), { keepOrder: true })
        .then(
          () => undefined,
          (e: unknown) => e,
        )
      expect(hasIamErrorCode(err, 'IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION') && err.meta).toEqual({
        place: 'policies[1]',
        policyId: 'deny-drafts',
      })
      expect(saves).not.toHaveBeenCalled()
      await new IamEngine({ adapter: fresh.adapter, cacheTTL: 0 }).admin.import(staging([denyDrafts, staff]), {
        keepOrder: true,
      })
      expect(await fresh.ids()).toEqual(['deny-drafts', 'staff'])
    })

    it('keepOrder moves stored policies inside withTransaction, and a failure there leaves the store to the rollback', async () => {
      const { adapter, ids } = prod([staff, denyDrafts])
      // A transaction of its own: the writes go to `tx`, which the store takes only when the import succeeds.
      const tx = prod([staff, denyDrafts])
      const engine = transactional(adapter)
      const failing = vi.spyOn(tx.adapter, 'savePolicy').mockRejectedValueOnce(new Error('connection lost'))
      const failed = await engine
        .withTransaction(tx.adapter)
        .admin.import(staging([denyDrafts, staff]), { keepOrder: true, mode: 'replace' })
        .then(
          () => undefined,
          (e: unknown) => e,
        )
      expect(failed).toBeInstanceOf(Error)
      expect([await ids(), await readsDraft(adapter)]).toEqual([['staff', 'deny-drafts'], true])
      failing.mockRestore()
      const done = prod([staff, denyDrafts])
      await engine
        .withTransaction(done.adapter)
        .admin.import(staging([denyDrafts, staff]), { keepOrder: true, mode: 'replace' })
      expect([await done.ids(), await readsDraft(done.adapter)]).toEqual([['deny-drafts', 'staff'], false])
      const fresh = prod([])
      await engine.withTransaction(fresh.adapter).admin.import(staging([staff, denyDrafts]), { keepOrder: true })
      expect(await fresh.ids()).toEqual(['staff', 'deny-drafts'])
    })

    it('CONTROL: without keepOrder the default combine writes what only denies first', async () => {
      const fresh = prod([])
      await new IamEngine({ adapter: fresh.adapter, cacheTTL: 0 }).admin.import(staging([staff, denyDrafts]))
      expect(await fresh.ids()).toEqual(['deny-drafts', 'staff'])
    })

    it('CONTROL: merge mode leaves a stored policy at its place', async () => {
      const { adapter, ids } = prod([staff, denyDrafts])
      const engine = new IamEngine({ adapter, cacheTTL: 0, mode: 'development', policyCombine: 'first-applicable' })
      await engine.admin.import(staging([denyDrafts, staff]), { mode: 'merge' })
      expect(await ids()).toEqual(['staff', 'deny-drafts'])
    })

    // keepOrder in merge mode neither wrote the snapshot's order nor refused, as stored policies out of place were found
    // only in replace mode. A first-applicable reader then decided in an order the snapshot did not give.
    it('keepOrder in merge mode refuses a move outside a transaction, before any write, and moves inside one', async () => {
      const { adapter, ids } = prod([staff, denyDrafts])
      const writes = [vi.spyOn(adapter, 'deletePolicy'), vi.spyOn(adapter, 'savePolicy'), vi.spyOn(adapter, 'saveRole')]
      const err = await new IamEngine({ adapter, cacheTTL: 0 }).admin
        .import(staging([denyDrafts, staff]), { keepOrder: true, mode: 'merge' })
        .then(
          () => undefined,
          (e: unknown) => e,
        )
      expect(hasIamErrorCode(err, 'IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION') && err.meta).toEqual({
        place: 'policies[1]',
        policyId: 'staff',
      })
      for (const write of writes) expect(write).not.toHaveBeenCalled()
      expect(await ids()).toEqual(['staff', 'deny-drafts'])

      const tx = prod([staff, denyDrafts, policy('kept', [rule('deny', ['delete'], ['*'])])])
      await transactional(adapter)
        .withTransaction(tx.adapter)
        .admin.import(staging([denyDrafts, staff]), { keepOrder: true, mode: 'merge' })
      expect([await tx.ids(), await readsDraft(tx.adapter)]).toEqual([['deny-drafts', 'kept', 'staff'], false])
    })

    // Where the driver's transaction does not hold, a moved policy deleted and then not saved stayed deleted, and a
    // deny with it. The engine cannot tell such a transaction from one that holds.
    // A delete that lands and then fails, as one that times out after the write, left the policy gone and the new one
    // never saved.
    it('saves a moved policy back as it was stored when its delete lands and then fails, then passes the error on', async () => {
      const { adapter, ids } = prod([denyDrafts, staff])
      const engine = transactional(adapter)
      const remove = adapter.deletePolicy.bind(adapter)
      vi.spyOn(adapter, 'deletePolicy').mockImplementation(async (id: string) => {
        await remove(id)
        throw new Error('timed out')
      })
      const err = await engine
        .withTransaction(adapter)
        .admin.import(staging([staff, denyDrafts]), { keepOrder: true, mode: 'replace' })
        .then(
          () => undefined,
          (e: unknown) => e,
        )
      const deniesWin = new IamEngine({ adapter, cacheTTL: 0 })
      expect([
        err instanceof Error && err.message,
        await ids(),
        await deniesWin.can('bob', 'read', { attributes: {}, type: 'draft' }),
      ]).toEqual(['timed out', ['staff', 'deny-drafts'], false])
    })

    it('saves a moved policy back as it was stored when its save fails after the delete, then passes the error on', async () => {
      const { adapter, ids } = prod([denyDrafts, staff])
      const engine = transactional(adapter)
      const save = adapter.savePolicy.bind(adapter)
      vi.spyOn(adapter, 'savePolicy').mockImplementation(async (p: Row) => {
        if (p.id === 'deny-drafts' && !failed) {
          failed = true
          throw new Error('connection lost')
        }
        return save(p)
      })
      let failed = false
      // The transaction writes straight to the store, as one that does not hold.
      const err = await engine
        .withTransaction(adapter)
        .admin.import(staging([staff, denyDrafts]), { keepOrder: true, mode: 'replace' })
        .then(
          () => undefined,
          (e: unknown) => e,
        )
      // The deny is there, so a reader on the default combine, where any deny wins, still refuses the draft.
      const deniesWin = new IamEngine({ adapter, cacheTTL: 0 })
      expect([
        err instanceof Error && err.message,
        await ids(),
        await deniesWin.can('bob', 'read', { attributes: {}, type: 'draft' }),
      ]).toEqual(['connection lost', ['staff', 'deny-drafts'], false])
    })
  })

  /** An HTTP adapter over a fake server holding `policies` and `roles`, which records every call. */
  function overHttp(policies: Row[], roles: AccessControl.IRole[]) {
    const calls: string[] = []
    const stored = { policies: new Map<string, unknown>(), roles: new Map<string, unknown>() }
    for (const p of policies) stored.policies.set(p.id, p)
    for (const r of roles) stored.roles.set(r.id, r)
    const reply = (body: unknown) =>
      ({ json: async () => body, ok: true, status: 200, text: async () => JSON.stringify(body) }) as Response
    const fetch = (async (input: string, init?: RequestInit) => {
      const { pathname } = new URL(input)
      const method = init?.method ?? 'GET'
      calls.push(`${method} ${pathname}`)
      const [kind, id] = pathname.split('/').filter(Boolean) as ['policies' | 'roles', string | undefined]
      const rows = stored[kind]
      if (method === 'GET') return reply([...rows.values()])
      if (method === 'PUT') {
        const row = JSON.parse(String(init?.body)) as { id: string }
        rows.set(row.id, row)
      }
      if (method === 'DELETE' && id !== undefined) rows.delete(decodeURIComponent(id))
      return reply({})
    }) as typeof globalThis.fetch
    const adapter = new IamHttpAdapter({ baseUrl: 'http://iam.test', fetch, retries: 0 })
    const ids = () => JSON.stringify([...stored.policies.keys(), ...stored.roles.keys()])
    return { adapter, calls, ids }
  }
  const refusal = (promise: Promise<unknown>) =>
    promise.then(
      () => undefined,
      (e: unknown) => e,
    )

  // The case the second review found: `team/a` passes the validator, and the HTTP adapter refuses it in the URL. In
  // replace mode the import had deleted `deny-old` by then, and wrote nothing new.
  it.each(['merge', 'replace'] as const)(
    'in %s mode, an id the HTTP adapter refuses stops it before its first write',
    async (mode) => {
      const keep = policy('keep', [rule('allow', ['read'], ['post'])])
      const http = overHttp([policy('deny-old', [rule('deny', ['delete'], ['*'])]), keep], [role('viewer')])
      const before = http.ids()
      const snapshot = {
        exportedAt: '',
        policies: [
          policy('team/a', [rule('allow', ['*'], ['*'])]),
          policy('deny-new', [rule('deny', ['delete'], ['*'])]),
          keep,
        ],
        roles: [role('viewer')],
        schemaVersion: 1,
      }
      const err = await refusal(
        new IamEngine({ adapter: http.adapter, cacheTTL: 0 }).admin.import(snapshot as never, { mode }),
      )
      expect(hasIamErrorCode(err, 'IAM_HTTP_ID_INVALID')).toBe(true)
      expect(http.ids()).toBe(before)
      expect(http.calls.every((call) => call.startsWith('GET '))).toBe(true)
    },
  )

  it('in replace mode, a stored id the HTTP adapter cannot delete stops it before its first write', async () => {
    // Both only deny, so they are deleted last, after the snapshot's allow-all is written.
    const http = overHttp(
      [policy('deny-old', [rule('deny', ['delete'], ['*'])]), policy('a/b', [rule('deny', ['*'], ['secret'])])],
      [role('viewer')],
    )
    const before = http.ids()
    const snapshot = {
      exportedAt: '',
      policies: [policy('allow-all', [rule('allow', ['*'], ['*'])])],
      roles: [role('viewer')],
      schemaVersion: 1,
    }
    const err = await refusal(
      new IamEngine({ adapter: http.adapter, cacheTTL: 0 }).admin.import(snapshot as never, { mode: 'replace' }),
    )
    expect(hasIamErrorCode(err, 'IAM_HTTP_ID_INVALID')).toBe(true)
    expect(http.ids()).toBe(before)
    expect(http.calls.every((call) => call.startsWith('GET '))).toBe(true)
  })
})

// SECURITY: import writes row by row, so a row the store refuses at its write stops it there, with the rows before it
// written. In replace mode that had deleted a stored deny. Every row is asked about first.
describe('admin.import asks the adapter about every row before its first write', () => {
  const stored = async (adapter: IamMemoryAdapter) =>
    JSON.stringify([await adapter.listPolicies(), await adapter.listRoles()])
  const refusal = (promise: Promise<unknown>) =>
    promise.then(
      () => undefined,
      (e: unknown) => e,
    )
  const tooLong = (name: string) => throwIamError('IAM_ENGINE_PARAM_INVALID', { name, reason: 'too-long' })

  it.each(['merge', 'replace'] as const)(
    'in %s mode, an assertWritableId that rejects stops it, which an unawaited one did not',
    async (mode) => {
      const { adapter, engine } = engineWith([goodPolicy('existing')])
      Object.assign(adapter, {
        assertWritableId: async (_kind: string, id: string) => {
          if (id === 'r2') tooLong('id')
        },
      })
      const before = await stored(adapter)
      const err = await refusal(
        engine.admin.import(snapshot([goodPolicy('p1')], [goodRole('r1'), goodRole('r2')]), { mode }),
      )
      expect(hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') && err.meta).toEqual({
        name: 'roles[1].id',
        reason: 'too-long',
      })
      expect(await stored(adapter)).toBe(before)
    },
  )

  // SECURITY: a store whose id column ignores case refuses a save while another spelling of its id is stored. An import
  // that brought `p1` and `P1`, or `EDITOR` where `editor` was stored, stopped at that save, with the rows before it
  // written, and in replace mode after its first deletes.
  it.each(['merge', 'replace'] as const)(
    'in %s mode, refuses ids the store keeps as one, naming both, before any write',
    async (mode) => {
      const { adapter, engine } = engineWith([goodPolicy('existing')], [goodRole('editor')])
      const asked: unknown[] = []
      Object.assign(adapter, {
        idsKeptAsOne: async (kind: string, ids: readonly string[]) => {
          asked.push([kind, ...ids])
          const kept = (kind === 'policy' ? await adapter.listPolicies() : await adapter.listRoles()).map((r) => r.id)
          const fold = (id: string) => id.toLowerCase()
          for (const [index, id] of ids.entries()) {
            const earlier = ids.findIndex((other) => fold(other) === fold(id))
            if (earlier < index) return { index, with: earlier }
            if (kept.some((other) => other !== id && fold(other) === fold(id))) return { index, with: 'stored' }
          }
          return undefined
        },
      })
      const before = await stored(adapter)
      const twoInSnapshot = await refusal(
        engine.admin.import(snapshot([goodPolicy('p1'), goodPolicy('p2'), goodPolicy('P1')], [goodRole('r1')]), {
          mode,
        }),
      )
      const oneStored = await refusal(
        engine.admin.import(snapshot([goodPolicy('p1')], [goodRole('r1'), goodRole('EDITOR')]), { mode }),
      )
      expect(
        [twoInSnapshot, oneStored].map((err) => hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') && err.meta),
      ).toEqual([
        { name: 'policies[2].id', reason: 'collides', with: 'policies[0].id' },
        { name: 'roles[1].id', reason: 'collides', with: 'stored' },
      ])
      expect(await stored(adapter)).toBe(before)
      // Each id once, as the import writes it: the last of the rows that hold it.
      asked.length = 0
      await engine.admin.import(snapshot([goodPolicy('p1'), goodPolicy('p1')], [goodRole('editor')]), { mode })
      expect(asked).toEqual([
        ['policy', 'p1'],
        ['role', 'editor'],
      ])
    },
  )

  it('asks assertWritableRow of every row, awaits it, and names the row it refuses', async () => {
    const { adapter, engine } = engineWith([goodPolicy('existing')])
    const asked: string[] = []
    Object.assign(adapter, {
      assertWritableRow: async (kind: string, row: { id: string; name: string }) => {
        asked.push(`${kind} ${row.id}`)
        if (row.name.length > 10) tooLong('name')
      },
    })
    const before = await stored(adapter)
    const err = await refusal(
      engine.admin.import(
        snapshot([goodPolicy('p1'), { ...goodPolicy('p2'), name: 'a name too long' }], [goodRole('r1')]),
        { mode: 'replace' },
      ),
    )
    expect(hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') && err.meta).toEqual({
      name: 'policies[1].name',
      reason: 'too-long',
    })
    expect(asked).toEqual(['policy p1', 'policy p2'])
    expect(await stored(adapter)).toBe(before)
  })

  // A role's `description` went to the store unchecked. Prisma and Postgres refuse one that is not text, at its write.
  it.each([
    ['a number', 5],
    ['an object', { en: 'Readers' }],
  ])('refuses a role whose description is %s, before any write', async (_label, description) => {
    const { adapter, engine } = engineWith([goodPolicy('existing')])
    const before = await stored(adapter)
    const err = await refusal(
      engine.admin.import(snapshot([goodPolicy('p1')], [goodRole('r1'), { ...goodRole('r2'), description }]), {
        mode: 'replace',
      }),
    )
    expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') && err.meta.issues).toEqual([
      expect.stringMatching(/^INVALID_TYPE at "roles\[1\]\.description": /),
    ])
    expect(await stored(adapter)).toBe(before)
  })

  it('names the row of a snapshot that 6.0.1 refuses, by its place, not its text', async () => {
    const { engine } = engineWith([])
    const policies = Array.from({ length: 50 }, (_, i) => goodPolicy(`p${i}`))
    policies[37] = { ...goodPolicy('p37'), name: 'bad\u0000name' }
    const err = await refusal(engine.admin.import(snapshot(policies)))
    expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') && err.meta).toEqual({
      issues: [expect.stringMatching(/^INVALID_TYPE at "policies\[37\]\.name": /)],
      kind: 'policy',
    })
  })

  // The import's actor goes to every row it saves. Too long for the store's column, it stopped the import at the first
  // save, after replace mode's first deletes.
  it('hands assertWritableRow the actor, so an actor the store refuses writes nothing', async () => {
    const { adapter, engine } = engineWith([goodPolicy('existing')])
    const actors: unknown[] = []
    Object.assign(adapter, {
      assertWritableRow: (_kind: string, _row: unknown, opts?: { actor?: string }) => {
        actors.push(opts?.actor)
        if ((opts?.actor?.length ?? 0) > 10) tooLong('actor')
      },
    })
    const before = await stored(adapter)
    const err = await refusal(
      engine.admin.import(
        snapshot([goodPolicy('p1')], [goodRole('r1')]),
        { mode: 'replace' },
        { actor: 'a'.repeat(11) },
      ),
    )
    expect(hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') && err.meta).toEqual({
      name: 'policies[0].actor',
      reason: 'too-long',
    })
    expect(actors).toEqual(['a'.repeat(11)])
    expect(await stored(adapter)).toBe(before)
  })

  it('saveRole refuses a description that is not text too, under the field alone', async () => {
    const { engine } = engineWith([])
    const err = await refusal(engine.admin.saveRole({ ...goodRole('r1'), description: 5 } as never))
    expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') && err.meta.issues).toEqual([
      expect.stringMatching(/^INVALID_TYPE at "description": /),
    ])
  })
})

describe('admin.import refuses options and store answers it cannot read', () => {
  // A mode the engine does not know ran as merge, so a replace typed 'Replace' kept every row the snapshot dropped.
  it.each([
    ['a mode in other case', { mode: 'Replace' }, /INVALID_TYPE at "options\.mode"/],
    ['a mode with a space', { mode: 'replace ' }, /INVALID_TYPE at "options\.mode"/],
    ['a misspelt keepOrder', { keeporder: true }, /UNKNOWN_FIELD at "options\.keeporder".*nearest: keepOrder/],
    ['a keepOrder that is not a boolean', { keepOrder: 'true' }, /INVALID_TYPE at "options\.keepOrder"/],
    ['options that are not an object', 'replace', /INVALID_TYPE at "options"/],
  ])('refuses %s before it reads or writes anything', async (_label, options, issue) => {
    const { adapter, engine } = engineWith([goodPolicy('stale')])
    const calls = [
      vi.spyOn(adapter, 'listPolicies'),
      vi.spyOn(adapter, 'savePolicy'),
      vi.spyOn(adapter, 'deletePolicy'),
    ]
    const err = await engine.admin.import(snapshot([goodPolicy('fresh')]), options as never).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') && err.meta.issues.join('\n')).toMatch(issue)
    for (const call of calls) expect(call).not.toHaveBeenCalled()
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['stale'])
  })

  // A list answered as null read as an empty store, so a replace deleted none of the stored rows the snapshot dropped.
  it.each(['listPolicies', 'listRoles'] as const)(
    'refuses a replace whose %s does not answer a list, before any write',
    async (list) => {
      const { adapter, engine } = engineWith([goodPolicy('stale')], [goodRole('stale-role')])
      vi.spyOn(adapter, list).mockResolvedValue(null as never)
      const writes = [
        vi.spyOn(adapter, 'savePolicy'),
        vi.spyOn(adapter, 'deletePolicy'),
        vi.spyOn(adapter, 'saveRole'),
        vi.spyOn(adapter, 'deleteRole'),
      ]
      const err = await engine.admin
        .import(snapshot([goodPolicy('fresh')], [goodRole('fresh-role')]), { mode: 'replace' })
        .then(
          () => undefined,
          (e: unknown) => e,
        )
      expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') && err.meta.issues).toEqual([`${list}: not an array`])
      for (const write of writes) expect(write).not.toHaveBeenCalled()
    },
  )

  it('refuses a merge whose listPolicies does not answer a list, before any write', async () => {
    const { adapter, engine } = engineWith([goodPolicy('stored')])
    vi.spyOn(adapter, 'listPolicies').mockResolvedValue({} as never)
    const save = vi.spyOn(adapter, 'savePolicy')
    await expect(engine.admin.import(snapshot([goodPolicy('fresh')]))).rejects.toMatchObject({
      code: 'IAM_VALIDATION_FAILED',
      meta: { issues: ['listPolicies: not an array'] },
    })
    expect(save).not.toHaveBeenCalled()
  })
})
