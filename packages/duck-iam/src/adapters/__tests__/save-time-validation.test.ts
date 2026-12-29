import { describe, expect, it } from 'vitest'
import { IamEngine } from '../../core/engine'
import { hasIamErrorCode, IamError, metaOf } from '../../core/errors'
import type { AccessControl, IamAdapter } from '../../core/types'
import { validatePolicy } from '../../core/validate'
import { iamAssertSavablePolicy, iamAssertSavableRole } from '../../shared/rows'
import { IamDrizzleAdapter } from '../drizzle'
import { type IamFile, IamFileAdapter } from '../file'
import { IamHttpAdapter } from '../http'
import { IamMemoryAdapter } from '../memory'
import { IamPrismaAdapter } from '../prisma'
import { IamRedisAdapter } from '../redis'

// Pins save-time shape validation: a row the read path would drop is refused on write by every adapter,
// so memory and file cannot hand the engine a row that redis/prisma/drizzle/http would read back as `null`.
const ADAPTERS = ['memory', 'file', 'redis', 'prisma', 'drizzle', 'http'] as const

/** `rules` is a string - the shape that arrives from an untyped source. */
const MALFORMED_POLICY: unknown = { algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: 'nope' }
/** `permissions` is a string, likewise. */
const MALFORMED_ROLE: unknown = { id: 'r1', name: 'R', permissions: 'nope' }

describe('every adapter refuses to save a row its reads would drop', () => {
  it.each(ADAPTERS)('%s refuses a policy whose rules is not an array', (adapter) => {
    expect(() => iamAssertSavablePolicy(adapter, MALFORMED_POLICY)).toThrow('IAM_VALIDATION_FAILED')
  })

  it.each(ADAPTERS)('%s refuses a role whose permissions is not an array', (adapter) => {
    expect(() => iamAssertSavableRole(adapter, MALFORMED_ROLE)).toThrow('IAM_VALIDATION_FAILED')
  })

  it('carries the validator issues, regardless of which adapter name is passed', () => {
    try {
      iamAssertSavablePolicy('redis', MALFORMED_POLICY)
      expect.unreachable()
    } catch (err) {
      expect(metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED').kind).toBe('policy')
    }
  })

  it('an error that comes after a warning still blocks the write', () => {
    const rule = {
      actions: ['read'],
      conditions: { all: [] },
      effect: 'allow',
      id: 'r',
      priority: 1,
      resources: ['post'],
    }
    const inert = { all: [{ field: 'subject.__proto__', operator: 'exists' }] }
    const rows = [
      { ...rule, conditions: inert },
      { ...rule, actions: [], id: 'r2' },
    ]
    const policy = { algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: rows }
    const types = validatePolicy(policy).issues.map((issue) => issue.type)
    expect(types).toEqual(['warning', 'error'])
    expect(() => iamAssertSavablePolicy('memory', policy)).toThrow('IAM_VALIDATION_FAILED')
  })

  // Controls: a well-formed row saves, and a warning-level issue (an empty role) does not block the write.
  it('control: a well-formed policy passes', () => {
    expect(() =>
      iamAssertSavablePolicy('memory', { algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] }),
    ).not.toThrow()
  })

  it('control: a warning-level issue does not block the write', () => {
    expect(() => iamAssertSavableRole('memory', { id: 'r1', name: 'R', permissions: [] })).not.toThrow()
  })
})

// SECURITY: a row Postgres or MySQL refuses failed in the middle of an import, after the allows before it were written
// and before the denies after it. A row a store keeps as other values could lose a deny. Every adapter refuses both at
// the write, and only there: its reads still take a row 6.0.0 stored that way.
describe('every adapter refuses a row a store would refuse or keep as another', () => {
  const rule = { actions: ['read'], conditions: { all: [] }, effect: 'deny', id: 'r', priority: 1, resources: ['post'] }
  const policy = { algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [rule] }
  const role = { id: 'r1', name: 'R', permissions: [{ action: 'read', resource: 'post' }] }
  const ROWS: [what: string, kind: 'policy' | 'role', row: object][] = [
    ['half of a surrogate pair in a description', 'policy', { ...policy, description: 'Cut \uD83D' }],
    ['half of a surrogate pair in a rule id', 'policy', { ...policy, rules: [{ ...rule, id: 'r\uDC00' }] }],
    ['half of a surrogate pair in a metadata key', 'role', { ...role, metadata: { 'k\uD800': 1 } }],
    ['U+0000 in a name', 'role', { ...role, name: 'a\u0000b' }],
    ['U+0000 in rule metadata', 'policy', { ...policy, rules: [{ ...rule, metadata: { note: '\u0000' } }] }],
    ['a version of 0', 'policy', { ...policy, version: 0 }],
    ['a name of white space', 'policy', { ...policy, name: '\u0085 ' }],
    ['no name', 'role', { ...role, name: undefined }],
    ['a scope of white space', 'role', { ...role, scope: '\t' }],
    [
      'a condition value of Infinity',
      'policy',
      {
        ...policy,
        rules: [
          { ...rule, conditions: { all: [{ field: 'subject.id', operator: 'lt', value: Number.POSITIVE_INFINITY }] } },
        ],
      },
    ],
  ]
  const CASES = ADAPTERS.flatMap((adapter) => ROWS.map(([what, kind, row]) => [adapter, what, kind, row] as const))

  it.each(CASES)('%s refuses %s', (adapter, _what, kind, row) => {
    const save = () => (kind === 'policy' ? iamAssertSavablePolicy(adapter, row) : iamAssertSavableRole(adapter, row))
    expect(save).toThrow('IAM_VALIDATION_FAILED')
  })

  it.each(ADAPTERS)('CONTROL: %s takes a whole surrogate pair, -0 and a large number', (adapter) => {
    const metadata = { 'k\u{1F986}': 'v\u{1F986}', n: 1e308, z: -0 }
    expect(() =>
      iamAssertSavablePolicy(adapter, { ...policy, description: 'Duck \u{1F986}', version: 3 }),
    ).not.toThrow()
    expect(() => iamAssertSavableRole(adapter, { ...role, metadata, name: ' R ', scope: 'org-1' })).not.toThrow()
  })
})

describe('the memory adapter refuses the write instead of storing it', () => {
  /**
   * An empty `actions` list is an error-level `MISSING_FIELD`, and stays typed so no cast is needed.
   * NOTE: duplicate rule ids or an unresolvable condition field are only warnings and would not block the write.
   */
  const noActions: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'p1',
    name: 'P',
    rules: [{ actions: [], conditions: { all: [] }, effect: 'allow', id: 'r', priority: 1, resources: ['post'] }],
  }

  it('refuses a policy the read path would drop, and stores nothing', async () => {
    const adapter = new IamMemoryAdapter({ roles: [] })
    await expect(adapter.savePolicy(noActions)).rejects.toThrow('IAM_VALIDATION_FAILED')
    expect(await adapter.getPolicy('p1')).toBeNull()
    expect(await adapter.listPolicies()).toEqual([])
  })

  it('refuses an invalid role the same way', async () => {
    const adapter = new IamMemoryAdapter({ roles: [] })
    const emptyScope: AccessControl.IRole = { id: 'r1', name: 'R', permissions: [], scope: '' }
    await expect(adapter.saveRole(emptyScope)).rejects.toThrow('IAM_VALIDATION_FAILED')
    expect(await adapter.getRole('r1')).toBeNull()
  })

  it('control: a well-formed policy still round-trips', async () => {
    const adapter = new IamMemoryAdapter({ roles: [] })
    const policy: AccessControl.IPolicy = { algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] }
    await adapter.savePolicy(policy)
    expect((await adapter.getPolicy('p1'))?.id).toBe('p1')
  })

  it('control: a well-formed role still round-trips', async () => {
    const adapter = new IamMemoryAdapter({ roles: [] })
    await adapter.saveRole({ id: 'r1', name: 'R', permissions: [{ action: 'read', resource: 'post' }] })
    expect((await adapter.getRole('r1'))?.id).toBe('r1')
  })
})

// SECURITY: a store keeps a copy of the row, and a copy holds only an object's own enumerable data. 6.0.0 checked the
// row it was given and stored the copy, so a getter, an inherited key or a key that is not enumerable passed the check
// and was not stored: a condition group came out as `{}`, which reads as no condition, and the rule granted everyone.
const isOwner = () => ({ field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' })

/** "Owner only", written as a class: its fields are getters of the class. */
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

/** A group whose list sits in a private field, read through a getter. */
class AllOf {
  readonly #items: readonly unknown[]
  constructor(items: readonly unknown[]) {
    this.#items = items
  }
  get all(): readonly unknown[] {
    return this.#items
  }
}

/** A grant whose condition is a getter, so its copy is a grant with no condition. */
class EditOwnDocs {
  readonly action = 'edit'
  readonly resource = 'doc'
  get conditions(): unknown {
    return { all: [isOwner()] }
  }
}

/** "Owner only" in shapes the validator reads as written and a copy turns into no condition. */
const LOSSY: readonly (readonly [string, () => unknown])[] = [
  ['a condition written as a class with getters', () => ({ all: [new OwnerOnly()] })],
  ['a group whose list is a getter', () => new AllOf([isOwner()])],
  ['a group made with Object.create', () => Object.create({ all: [isOwner()] })],
  [
    'a group whose key is not enumerable',
    () => Object.defineProperty({}, 'all', { enumerable: false, value: [isOwner()] }),
  ],
  ['an inner group whose list is a getter', () => ({ all: [isOwner(), new AllOf([isOwner()])] })],
]

const ruleWith = (conditions: unknown) => ({
  actions: ['edit'],
  conditions,
  effect: 'allow',
  id: 'r1',
  priority: 1,
  resources: ['doc'],
})
const policyWith = (conditions: unknown) =>
  ({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [ruleWith(conditions)] }) as never
const roleWith = (permission: unknown) => ({ id: 'editor', name: 'Editor', permissions: [permission] }) as never

/** An in-memory `IFS`, so the file adapter runs its real load and flush. */
function memFs(): IamFile.IFS {
  const files = new Map<string, string>()
  return {
    async mkdir() {
      return undefined
    },
    async readFile(path) {
      const v = files.get(path)
      if (v === undefined) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      return v
    },
    async rename(from, to) {
      const v = files.get(from)
      if (v === undefined) throw new Error('ENOENT')
      files.delete(from)
      files.set(to, v)
    },
    async writeFile(path, data) {
      files.set(path, data)
    },
  }
}

type Store = { adapter: IamAdapter.IAdapter; written: () => Promise<string[]> }

/** Each adapter, with what it stored (memory, file) or handed its backend (the rest) as JSON. */
const STORES: Record<(typeof ADAPTERS)[number], () => Store> = {
  memory: () => {
    const adapter = new IamMemoryAdapter()
    const written = async () =>
      [...(await adapter.listPolicies()), ...(await adapter.listRoles())].map((row) => JSON.stringify(row))
    return { adapter, written }
  },
  file: () => {
    const adapter = new IamFileAdapter({ fs: memFs(), path: '/store/iam.json', rootDir: '/store' })
    const written = async () =>
      [...(await adapter.listPolicies()), ...(await adapter.listRoles())].map((row) => JSON.stringify(row))
    return { adapter, written }
  },
  redis: () => {
    const sent: string[] = []
    const client = {
      // Nothing is stored, so a new policy finds no place in the saved order yet.
      async hget() {
        return null
      },
      async hgetall() {
        return {}
      },
      async hkeys() {
        return []
      },
      async hdel() {
        return 0
      },
      async hset(key: string, _field: string, value: string) {
        if (key !== 'policy-order') sent.push(value)
        return 1
      },
    }
    return { adapter: new IamRedisAdapter({ client: client as never }), written: async () => sent }
  },
  prisma: () => {
    const sent: string[] = []
    const upsert = async ({ create }: { create: unknown }) => {
      sent.push(JSON.stringify(create))
    }
    // Nothing is stored, so the lookup for another spelling of the id before each upsert finds no row.
    const findUnique = async () => null
    const prisma = { accessPolicy: { findUnique, upsert }, accessRole: { findUnique, upsert } }
    return { adapter: new IamPrismaAdapter(prisma as never), written: async () => sent }
  },
  drizzle: () => {
    const sent: string[] = []
    const db = {
      insert: () => ({
        values: (row: unknown) => ({
          onConflictDoUpdate: () => {
            sent.push(JSON.stringify(row))
            // The row written, as `RETURNING` names it; a policy or role upsert asks for it.
            const done = Promise.resolve()
            return { returning: async () => [{ id: 'written' }], then: done.then.bind(done) }
          },
        }),
      }),
    }
    const table = { id: {} }
    const op = () => ({})
    const adapter = new IamDrizzleAdapter({
      db,
      ops: { and: op, eq: op, isNull: op, or: op },
      tables: { assignments: table, attrs: table, policies: table, roles: table },
    } as never)
    return { adapter, written: async () => sent }
  },
  http: () => {
    const sent: string[] = []
    const fetch = async (_url: string | URL | Request, init?: RequestInit) => {
      sent.push(String(init?.body))
      return new Response('{}', { headers: { 'content-type': 'application/json' } })
    }
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://api.test',
      fetch: fetch as unknown as typeof globalThis.fetch,
      retries: 0,
    })
    return { adapter, written: async () => sent }
  },
}

describe('every adapter checks the copy it stores, not the object it was given', () => {
  for (const [label, conditions] of LOSSY) {
    it.each(ADAPTERS)(`%s refuses ${label}, in a policy and in a role, and stores nothing`, async (name) => {
      const { adapter, written } = STORES[name]()
      await expect(adapter.savePolicy(policyWith(conditions()))).rejects.toThrow('IAM_VALIDATION_FAILED')
      const grant = { action: 'edit', conditions: conditions(), resource: 'doc' }
      await expect(adapter.saveRole(roleWith(grant))).rejects.toThrow('IAM_VALIDATION_FAILED')
      expect(await written()).toEqual([])
    })
  }

  // The copy of these is valid, so only comparing it with the row can tell: each grants more than the row as written.
  it.each(ADAPTERS)(
    '%s refuses a grant whose condition is a getter, which its copy grants unconditionally',
    async (name) => {
      const { adapter, written } = STORES[name]()
      await expect(adapter.saveRole(roleWith(new EditOwnDocs()))).rejects.toThrow('IAM_VALIDATION_FAILED')
      expect(await written()).toEqual([])
    },
  )

  it.each(ADAPTERS)(
    '%s refuses a policy whose targets is a getter, which its copy applies to everyone',
    async (name) => {
      const { adapter, written } = STORES[name]()
      const policy = Object.defineProperty(policyWith({ all: [isOwner()] }), 'targets', {
        enumerable: false,
        value: { roles: ['admin'] },
      })
      await expect(adapter.savePolicy(policy)).rejects.toThrow('IAM_VALIDATION_FAILED')
      expect(await written()).toEqual([])
    },
  )

  it('names where the copy lost the key', async () => {
    const err = await new IamMemoryAdapter().savePolicy(policyWith({ all: [new OwnerOnly()] })).then(
      () => undefined,
      (e: unknown) => e,
    )
    const { issues } = metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')
    expect(issues[0]).toContain('rules[0].conditions.all[0].field')
  })

  // A getter that answers one way to the check and another way to the copy: only checking the copy refuses it.
  it('refuses a row whose getter hands the copy what the check would have refused', async () => {
    let reads = 0
    let honest = Number.POSITIVE_INFINITY
    const rule = Object.defineProperty(ruleWith(undefined), 'conditions', {
      enumerable: true,
      get: () => (++reads <= honest ? { all: [isOwner()] } : {}),
    })
    const policy = { algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [rule] }
    expect(validatePolicy(policy).valid).toBe(true)
    // As many reads as the check makes answer honestly; the copy reads once more.
    honest = reads
    reads = 0
    const adapter = new IamMemoryAdapter()
    await expect(adapter.savePolicy(policy as never)).rejects.toThrow('IAM_VALIDATION_FAILED')
    expect(await adapter.listPolicies()).toEqual([])
  })

  it.each(ADAPTERS)('CONTROL: %s stores the same rows written as plain objects, condition and all', async (name) => {
    const { adapter, written } = STORES[name]()
    await adapter.savePolicy(policyWith({ all: [isOwner()] }))
    await adapter.saveRole(roleWith({ action: 'edit', conditions: { all: [isOwner()] }, resource: 'doc' }))
    const rows = await written()
    expect(rows).toHaveLength(2)
    for (const row of rows) expect(row).toContain('resource.attributes.ownerId')
  })

  it.each(ADAPTERS)('CONTROL: %s stores a row built from a class whose fields are its own', async (name) => {
    class Grant {
      readonly action = 'edit'
      readonly resource = 'doc'
      readonly conditions = { all: [isOwner()] }
    }
    const { adapter, written } = STORES[name]()
    await adapter.saveRole(roleWith(new Grant()))
    expect(await written()).toHaveLength(1)
  })
})

/** The issues of the `IAM_VALIDATION_FAILED` a save was refused with, or `[]` when it was not refused so. */
async function refusedWith(save: Promise<void>): Promise<string[]> {
  const err = await save.then(
    () => undefined,
    (e: unknown) => e,
  )
  return hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') ? [...err.meta.issues] : []
}

/** `items` after a hole, which JSON writes as `null`. */
function afterHole(...items: unknown[]): unknown[] {
  const list: unknown[] = []
  list.length = 1
  list.push(...items)
  return list
}

/** "Team eng only", with an operand JSON writes as `null`. */
const onTeam = (operator: string, value: unknown) => ({
  all: [{ field: 'subject.attributes.team', operator, value }],
})

// SECURITY: every adapter but memory writes the row as JSON, and so does the file adapter, read again when it starts.
// JSON writes NaN, Infinity and a hole as `null`, and `eq null` and `in [null]` match a subject that lacks the
// attribute, so "team eng only" was stored as "team eng, and anyone with no team". 6.0.0 checked the operand as
// written and saved it.
const UNWRITABLE: readonly (readonly [string, string, () => unknown])[] = [
  ['eq NaN', 'eq', () => Number.NaN],
  ['in [ , "eng"]', 'in', () => afterHole('eng')],
  ['in [Infinity, "eng"]', 'in', () => [Number.POSITIVE_INFINITY, 'eng']],
]

describe('every adapter refuses an operand JSON would write as null', () => {
  for (const [label, operator, value] of UNWRITABLE) {
    it.each(ADAPTERS)(`%s refuses ${label} at the operand, in a policy and in a role grant`, async (name) => {
      const { adapter, written } = STORES[name]()
      expect(await refusedWith(adapter.savePolicy(policyWith(onTeam(operator, value()))))).toContainEqual(
        expect.stringContaining('OPERAND_TYPE_MISMATCH at "rules[0].conditions.all[0].value"'),
      )
      const grant = { action: 'edit', conditions: onTeam(operator, value()), resource: 'doc' }
      expect(await refusedWith(adapter.saveRole(roleWith(grant)))).toContainEqual(
        expect.stringContaining('OPERAND_TYPE_MISMATCH at "permissions[0].conditions.all[0].value"'),
      )
      expect(await written()).toEqual([])
    })
  }

  it('a subject with no team is not let in by a rule saved through the file adapter and read again', async () => {
    const fs = memFs()
    const open = () => new IamFileAdapter({ fs, path: '/store/iam.json', rootDir: '/store' })
    for (const [, operator, value] of UNWRITABLE) {
      await open()
        .savePolicy(policyWith(onTeam(operator, value())))
        .catch(() => undefined)
      const engine = new IamEngine({ adapter: open(), mode: 'production' })
      expect(await engine.can('nobody', 'edit', { attributes: {}, id: 'd1', type: 'doc' })).toBe(false)
    }
  })

  it.each(ADAPTERS)(
    'CONTROL: %s stores null, zero and finite numbers in an operand, which JSON keeps',
    async (name) => {
      const { adapter, written } = STORES[name]()
      await adapter.savePolicy(policyWith(onTeam('in', [null, 0, 1.5, 'eng'])))
      await adapter.saveRole(roleWith({ action: 'edit', conditions: onTeam('eq', 0), resource: 'doc' }))
      expect(await written()).toHaveLength(2)
    },
  )
})

/** A policy whose one rule carries `metadata`. */
const policyWithMetadata = (metadata: unknown) =>
  ({
    algorithm: 'deny-overrides',
    id: 'p1',
    name: 'P',
    rules: [{ ...ruleWith({ all: [isOwner()] }), metadata }],
  }) as never
/** A role that carries `metadata`. */
const roleWithMetadata = (metadata: unknown) =>
  ({ id: 'editor', metadata, name: 'Editor', permissions: [{ action: 'edit', resource: 'doc' }] }) as never
/** Metadata that holds itself. */
const holdingItself = (): Record<string, unknown> => {
  const metadata: Record<string, unknown> = { owner: 'ops' }
  metadata.self = metadata
  return metadata
}

// A row no copy can be made of, and one JSON cannot write. 6.0.0 threw the runtime's own DataCloneError, or, on the five
// adapters that write JSON, TypeError, with no code and no path. Each failed closed, and is now refused with the code a
// save refuses any row with. Memory refuses a row JSON cannot write too, so that it stores what the others store.
describe('a row no copy can be made of is refused with its code and where', () => {
  /** What a case saves, and the issue the save is refused with. */
  type Refused = [label: string, save: (adapter: IamAdapter.IAdapter) => Promise<void>, issue: RegExp]

  const UNCOPIABLE: Refused[] = [
    [
      'a policy that is a Proxy',
      (adapter) => adapter.savePolicy(new Proxy(policyWith({ all: [isOwner()] }), {})),
      /^INVALID_TYPE: /,
    ],
    [
      'a policy with a Proxy condition',
      (adapter) => adapter.savePolicy(policyWith({ all: [new Proxy(isOwner(), {})] })),
      /^INVALID_TYPE at "rules\[0\]\.conditions\.all\[0\]": /,
    ],
    [
      'a function in the metadata of a rule',
      (adapter) => adapter.savePolicy(policyWithMetadata({ cb: () => 1 })),
      /^INVALID_TYPE at "rules\[0\]\.metadata\.cb": /,
    ],
    [
      'a role with a Proxy grant',
      (adapter) => adapter.saveRole(roleWith(new Proxy({ action: 'edit', resource: 'doc' }, {}))),
      /^INVALID_TYPE at "permissions\[0\]": /,
    ],
    [
      'a symbol in the metadata of a role',
      (adapter) => adapter.saveRole(roleWithMetadata({ tag: Symbol('x') })),
      /^INVALID_TYPE at "metadata\.tag": /,
    ],
  ]

  const UNWRITABLE_AS_JSON: Refused[] = [
    [
      'a bigint in the metadata of a rule',
      (adapter) => adapter.savePolicy(policyWithMetadata({ n: 1n })),
      /^INVALID_TYPE at "rules\[0\]\.metadata\.n": /,
    ],
    [
      'metadata of a rule that holds itself',
      (adapter) => adapter.savePolicy(policyWithMetadata(holdingItself())),
      /^INVALID_TYPE at "rules\[0\]\.metadata\.self": /,
    ],
    [
      'a bigint in the metadata of a role',
      (adapter) => adapter.saveRole(roleWithMetadata({ n: 1n })),
      /^INVALID_TYPE at "metadata\.n": /,
    ],
  ]

  describe.each(ADAPTERS)('%s', (name) => {
    it.each([...UNCOPIABLE, ...UNWRITABLE_AS_JSON])('refuses %s, and writes nothing', async (_label, save, issue) => {
      const { adapter, written } = STORES[name]()
      expect(await refusedWith(save(adapter))).toEqual([expect.stringMatching(issue)])
      expect(await written()).toEqual([])
    })
  })

  /** The HTTP adapter over a backend that holds nothing, for an admin write, which reads the store first. */
  const emptyHttp = (): Store => {
    const sent: string[] = []
    const fetch = async (_url: string | URL | Request, init?: RequestInit) => {
      if (init?.method === 'PUT') sent.push(String(init.body))
      return new Response('[]', { headers: { 'content-type': 'application/json' } })
    }
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://api.test',
      fetch: fetch as unknown as typeof globalThis.fetch,
      retries: 0,
    })
    return { adapter, written: async () => sent }
  }

  it.each<[string, () => Store]>([
    ['file', STORES.file],
    ['http', emptyHttp],
  ])('on %s, engine.admin refuses a bigint before it hands the adapter the row', async (_name, store) => {
    const { adapter, written } = store()
    const admin = new IamEngine({ adapter, mode: 'production' }).admin
    // The engine's own refusal, which carries no message.
    expect(await refusedWith(admin.savePolicy(policyWithMetadata({ n: 1n })))).toEqual([
      'INVALID_TYPE at "rules[0].metadata.n"',
    ])
    expect(await written()).toEqual([])
  })

  it.each(ADAPTERS)('CONTROL: %s stores metadata of plain data', async (name) => {
    const { adapter, written } = STORES[name]()
    await adapter.savePolicy(policyWithMetadata({ owner: 'ops', tags: ['a', 'b'] }))
    await adapter.saveRole(roleWithMetadata({ owner: 'ops' }))
    expect(await written()).toHaveLength(2)
  })
})
