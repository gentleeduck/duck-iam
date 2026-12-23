import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { hasIamErrorCode, type IamError, metaOf } from '../../errors'
import type { AccessControl, IamPrimitives } from '../../types'
import { type IamValidate, validatePolicy, validateRole } from '../../validate'
import { IamEngine } from '../engine'

function buildEngine() {
  // Holds `editor` since `assignRole` refuses unknown role ids; these cases test the argument checks in front.
  const adapter = new IamMemoryAdapter<string, string, string, string>({
    roles: [{ id: 'editor', name: 'Editor', permissions: [] }],
  })
  const engine = new IamEngine<string, string, string, string, 'production'>({
    adapter,
    mode: 'production',
    defaultEffect: 'deny',
  })
  return { adapter, engine }
}

async function paramInvalid(promise: Promise<unknown>) {
  const err = await promise.then(
    () => {
      throw new Error('expected to throw')
    },
    (e: unknown) => e,
  )
  expect(hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID')).toBe(true)
  return metaOf(err as IamError<'IAM_ENGINE_PARAM_INVALID'>, 'IAM_ENGINE_PARAM_INVALID')
}

async function attributesParamInvalid(promise: Promise<unknown>) {
  const err = await promise.then(
    () => {
      throw new Error('expected to throw')
    },
    (e: unknown) => e,
  )
  expect(hasIamErrorCode(err, 'IAM_ENGINE_ATTRIBUTES_PARAM_INVALID')).toBe(true)
  return metaOf(err as IamError<'IAM_ENGINE_ATTRIBUTES_PARAM_INVALID'>, 'IAM_ENGINE_ATTRIBUTES_PARAM_INVALID')
}

describe('engine.admin input validation', () => {
  describe('assignRole', () => {
    it('rejects null subjectId without touching the adapter', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.assignRole(null as unknown as string, 'editor'))
      expect(meta).toMatchObject({ name: 'subjectId', reason: 'empty', got: 'null' })
    })

    it('rejects numeric subjectId', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.assignRole(42 as unknown as string, 'editor'))
      expect(meta).toMatchObject({ name: 'subjectId', reason: 'empty', got: 'number' })
    })

    it('rejects empty-string roleId', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.assignRole('user-1', ''))
      expect(meta).toMatchObject({ name: 'roleId', reason: 'empty' })
    })

    it('rejects object roleId', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.assignRole('user-1', { id: 'editor' } as unknown as string))
      expect(meta).toMatchObject({ name: 'roleId', reason: 'empty', got: 'object' })
    })

    it('rejects array scope', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.assignRole('user-1', 'editor', [] as unknown as string))
      expect(meta).toMatchObject({ name: 'scope', reason: 'empty' })
    })

    it('accepts undefined scope (unscoped assignment)', async () => {
      const { adapter, engine } = buildEngine()
      await engine.admin.assignRole('user-1', 'editor')
      const roles = await adapter.getSubjectRoles('user-1')
      expect(roles).toContain('editor')
    })

    it.each(['subjectId', 'roleId', 'scope'] as const)('rejects a %s over 1,024 characters', async (name) => {
      const { engine } = buildEngine()
      const write = (text: string) =>
        engine.admin.assignRole(
          name === 'subjectId' ? text : 'user-1',
          name === 'roleId' ? text : 'editor',
          name === 'scope' ? text : undefined,
        )
      expect(await paramInvalid(write('x'.repeat(1025)))).toEqual({ length: 1025, name, reason: 'too-long' })
      // At the cap the text itself is fine; a role id that names no role is the adapter's to refuse.
      if (name === 'roleId') await expect(write('x'.repeat(1024))).rejects.not.toThrow('IAM_ENGINE_PARAM_INVALID')
      else await expect(write('x'.repeat(1024))).resolves.toBeUndefined()
    })

    it('error text never echoes the offending value', async () => {
      const { engine } = buildEngine()
      const secret = 'attacker-controlled-secret-marker'
      try {
        await engine.admin.assignRole(secret as unknown as string, '<bad>')
      } catch (err) {
        expect(String(err)).not.toContain(secret)
        expect(String(err)).not.toContain('<bad>')
      }
    })

    it('does not touch the adapter when validation fails', async () => {
      const { adapter, engine } = buildEngine()
      await engine.admin.assignRole('user-1', 'editor')
      const before = await adapter.getSubjectRoles('user-1')
      await expect(engine.admin.assignRole('user-1', null as unknown as string)).rejects.toThrow()
      const after = await adapter.getSubjectRoles('user-1')
      expect(after).toEqual(before)
    })
  })

  describe('revokeRole', () => {
    it('rejects non-string subjectId', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.revokeRole({} as unknown as string, 'editor'))
      expect(meta).toMatchObject({ name: 'subjectId', reason: 'empty', got: 'object' })
    })

    it('rejects non-string roleId', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.revokeRole('user-1', undefined as unknown as string))
      expect(meta).toMatchObject({ name: 'roleId', reason: 'empty', got: 'undefined' })
    })

    it('rejects empty-string scope', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.revokeRole('user-1', 'editor', ''))
      expect(meta).toMatchObject({ name: 'scope', reason: 'empty' })
    })
  })

  // SECURITY: the refusal goes back to the caller as a 400, and some messages quote the value that was sent.
  describe('a refused policy or role', () => {
    const SENT = 'what-the-caller-sent'
    const condition = { field: 'subject.id', operator: SENT, value: 1 }
    const badPolicy = {
      algorithm: SENT,
      id: 'p',
      name: 'P',
      rules: [
        {
          actions: ['read'],
          conditions: { all: [condition] },
          effect: SENT,
          id: 'r',
          priority: 1,
          resources: ['post'],
        },
      ],
    }
    const conditions = { all: [condition, condition, condition] }
    const badRole = { id: 'r', name: 'R', permissions: [{ action: 'read', conditions, resource: 'post' }] }

    it.each<[string, (admin: ReturnType<typeof buildEngine>['engine']['admin']) => Promise<unknown>, unknown]>([
      ['savePolicy', (admin) => admin.savePolicy(badPolicy as never), validatePolicy(badPolicy)],
      ['saveRole', (admin) => admin.saveRole(badRole as never), validateRole(badRole)],
      [
        'import',
        (admin) => admin.import({ exportedAt: '', policies: [badPolicy], roles: [], schemaVersion: 1 } as never),
        validatePolicy(badPolicy),
      ],
    ])('%s says what is wrong and where, never what was sent', async (_name, write, found) => {
      const said = (found as IamValidate.IResult).issues.filter((issue) => issue.type === 'error')
      expect(said.filter((issue) => issue.message.includes(SENT)).length).toBeGreaterThan(2)

      const err = await write(buildEngine().engine.admin).then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
      const { issues } = metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')
      expect(issues).toEqual(said.map((issue) => `${issue.code} at "${issue.path}"`))
    })
  })

  describe('setAttributes', () => {
    it('rejects array attrs', async () => {
      const { engine } = buildEngine()
      const meta = await attributesParamInvalid(
        engine.admin.setAttributes('user-1', [] as unknown as Parameters<typeof engine.admin.setAttributes>[1]),
      )
      expect(meta).toMatchObject({ reason: 'not-object', got: 'array' })
    })

    it('rejects null attrs', async () => {
      const { engine } = buildEngine()
      const meta = await attributesParamInvalid(
        engine.admin.setAttributes('user-1', null as unknown as Parameters<typeof engine.admin.setAttributes>[1]),
      )
      expect(meta).toMatchObject({ reason: 'not-object', got: 'null' })
    })

    it('rejects primitive attrs', async () => {
      const { engine } = buildEngine()
      const meta = await attributesParamInvalid(
        engine.admin.setAttributes(
          'user-1',
          'admin=true' as unknown as Parameters<typeof engine.admin.setAttributes>[1],
        ),
      )
      expect(meta).toMatchObject({ reason: 'not-object', got: 'string' })
    })

    it('rejects non-string subjectId before checking attrs', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.setAttributes(null as unknown as string, { admin: true }))
      expect(meta).toMatchObject({ name: 'subjectId', reason: 'empty', got: 'null' })
    })

    it('rejects more than 256 keys', async () => {
      const { adapter, engine } = buildEngine()
      const bag = (keys: number) => Object.fromEntries(Array.from({ length: keys }, (_, i) => [`k${i}`, i]))
      const meta = await attributesParamInvalid(engine.admin.setAttributes('user-1', bag(257)))
      expect(meta).toEqual({ count: 257, reason: 'too-many-keys' })
      await engine.admin.setAttributes('user-1', bag(256))
      expect(Object.keys(await adapter.getSubjectAttributes('user-1'))).toHaveLength(256)
    })

    it('rejects a bag nested more than 16 deep', async () => {
      const { adapter, engine } = buildEngine()
      const nested = (depth: number): IamPrimitives.Attributes => {
        let bag: IamPrimitives.Attributes = { leaf: 1 }
        for (let i = 1; i < depth; i++) bag = { in: bag } as IamPrimitives.Attributes
        return bag
      }
      const refused = (depth: number) => attributesParamInvalid(engine.admin.setAttributes('user-1', nested(depth)))
      expect(await refused(17)).toEqual({ depth: 17, reason: 'too-deep' })
      // Deep enough to overflow a walk that does not stop by itself.
      expect(await refused(50_000)).toEqual({ depth: 33, reason: 'too-deep' })
      // Under any key and any list item, not only the first.
      const buried = { shallow: 1, list: [1, nested(15)] } as IamPrimitives.Attributes
      expect(await attributesParamInvalid(engine.admin.setAttributes('user-1', buried))).toEqual({
        depth: 17,
        reason: 'too-deep',
      })

      await engine.admin.setAttributes('user-1', nested(16))
      expect(await adapter.getSubjectAttributes('user-1')).toEqual(nested(16))
    })

    it('accepts a plain object', async () => {
      const { adapter, engine } = buildEngine()
      await engine.admin.setAttributes('user-1', { tier: 'gold' })
      const attrs = await adapter.getSubjectAttributes('user-1')
      expect(attrs).toEqual({ tier: 'gold' })
    })
  })

  describe('actor', () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      description: '',
      id: 'p1',
      name: 'p1',
      rules: [
        {
          actions: ['read'],
          conditions: { all: [{ field: 'action', operator: 'eq', value: 'read' }] },
          effect: 'allow',
          id: 'r1',
          priority: 1,
          resources: ['post'],
        },
      ],
      version: 1,
    }
    // `string & number` is `never`, so the off-contract actor type-checks without a cast.
    const opts = Object.assign({ actor: 'x' }, { actor: 42 })
    type Admin = ReturnType<typeof buildEngine>['engine']['admin']
    const writes: [string, (admin: Admin) => Promise<unknown>][] = [
      ['savePolicy', (a) => a.savePolicy({ ...policy, id: 'p2' }, opts)],
      ['deletePolicy', (a) => a.deletePolicy('p1', opts)],
      ['saveRole', (a) => a.saveRole({ id: 'viewer', name: 'Viewer', permissions: [] }, opts)],
      ['deleteRole', (a) => a.deleteRole('editor', opts)],
      ['assignRole', (a) => a.assignRole('user-2', 'editor', undefined, opts)],
      ['revokeRole', (a) => a.revokeRole('user-1', 'editor', undefined, opts)],
      ['updateAssignmentScope', (a) => a.updateAssignmentScope('user-1', 'editor', undefined, 'org-1', opts.actor)],
      ['assignRoles', (a) => a.assignRoles([{ opts, roleId: 'editor', subjectId: 'user-2' }])],
      ['revokeRoles', (a) => a.revokeRoles([{ opts, roleId: 'editor', subjectId: 'user-1' }])],
      [
        'moveRoleScopes',
        (a) => a.moveRoleScopes([{ actor: opts.actor, roleId: 'editor', subjectId: 'user-1', toScope: 'org-1' }]),
      ],
      ['setAttributes', (a) => a.setAttributes('user-1', { plan: 'pro' }, opts)],
      [
        'import',
        (a) => a.import({ exportedAt: '', policies: [{ ...policy, id: 'p2' }], roles: [], schemaVersion: 1 }, {}, opts),
      ],
    ]

    it.each(writes)('%s rejects a non-string actor before writing', async (_, write) => {
      const { adapter, engine } = buildEngine()
      await engine.admin.savePolicy(policy)
      await engine.admin.assignRole('user-1', 'editor')
      const state = async () => [
        await adapter.listPolicies(),
        await adapter.listRoles(),
        await adapter.getSubjectScopedRoles('user-1'),
        await adapter.getSubjectRoles('user-2'),
        await adapter.getSubjectAttributes('user-1'),
      ]
      const before = await state()
      const meta = await paramInvalid(write(engine.admin))
      expect(meta).toMatchObject({ name: 'actor', reason: 'empty', got: 'number' })
      expect(await state()).toEqual(before)
    })
  })

  describe('getAttributes / getRole / getPolicy / deleteRole / deletePolicy', () => {
    it('getAttributes rejects non-string subjectId', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.getAttributes(''))
      expect(meta).toMatchObject({ name: 'subjectId', reason: 'empty' })
    })

    it('getRole rejects non-string id', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.getRole(0 as unknown as string))
      expect(meta).toMatchObject({ name: 'id', reason: 'empty', got: 'number' })
    })

    it('getPolicy rejects non-string id', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.getPolicy(false as unknown as string))
      expect(meta).toMatchObject({ name: 'id', reason: 'empty', got: 'boolean' })
    })

    it('deleteRole rejects empty id', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.deleteRole(''))
      expect(meta).toMatchObject({ name: 'id', reason: 'empty' })
    })

    it('deletePolicy rejects empty id', async () => {
      const { engine } = buildEngine()
      const meta = await paramInvalid(engine.admin.deletePolicy(''))
      expect(meta).toMatchObject({ name: 'id', reason: 'empty' })
    })
  })
})

// SECURITY: a copy holds only an object's own enumerable data. The engine checked the row it was given and handed the
// adapter that row, which a store copies or serializes; a condition written with getters came out as `{}` there, which
// reads as no condition. The engine checks a copy and hands the adapter that copy.
describe('an admin write checks the copy it hands the adapter', () => {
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

  /** Keeps what it is handed and checks nothing, as a custom adapter may. */
  class Keeps extends IamMemoryAdapter<string, string, string, string> {
    readonly handed: unknown[] = []
    override async savePolicy(p: AccessControl.IPolicy): Promise<void> {
      this.handed.push(p)
    }
    override async saveRole(r: AccessControl.IRole): Promise<void> {
      this.handed.push(r)
    }
  }

  const adminOf = (adapter: Keeps) =>
    new IamEngine<string, string, string, string, 'production'>({ adapter, mode: 'production' }).admin
  const policy = (conditions: unknown) =>
    ({
      algorithm: 'deny-overrides',
      id: 'p1',
      name: 'P',
      rules: [{ actions: ['edit'], conditions, effect: 'allow', id: 'r1', priority: 1, resources: ['doc'] }],
    }) as never
  const role = (conditions: unknown) =>
    ({ id: 'editor', name: 'Editor', permissions: [{ action: 'edit', conditions, resource: 'doc' }] }) as never
  type Admin = ReturnType<typeof adminOf>

  it.each<[string, (admin: Admin) => Promise<unknown>]>([
    ['savePolicy', (admin) => admin.savePolicy(policy({ all: [new OwnerOnly()] }))],
    ['saveRole', (admin) => admin.saveRole(role({ all: [new OwnerOnly()] }))],
    [
      'import',
      (admin) =>
        admin.import({ exportedAt: '', policies: [policy({ all: [new OwnerOnly()] })], roles: [], schemaVersion: 1 }),
    ],
  ])('%s refuses a condition written as a class with getters, before the adapter', async (_name, write) => {
    const adapter = new Keeps()
    const err = await write(adminOf(adapter)).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
    const { issues } = metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')
    expect(issues[0]).toMatch(/^INVALID_TYPE at "(rules|permissions)\[0\]\.conditions\.all\[0\]\.field"$/)
    expect(adapter.handed).toEqual([])
  })

  // SECURITY: an adapter that writes JSON writes NaN, Infinity and a hole as `null`, which `eq` and `in` match on a
  // subject that lacks the attribute. The admin write refuses each before the adapter, at the operand.
  const onTeam = (value: unknown) => ({ all: [{ field: 'subject.attributes.team', operator: 'in', value }] })
  const afterHole = (...items: unknown[]): unknown[] => {
    const list: unknown[] = []
    list.length = 1
    list.push(...items)
    return list
  }
  it.each<[string, (admin: Admin) => Promise<unknown>]>([
    ['savePolicy', (admin) => admin.savePolicy(policy(onTeam([Number.NaN, 'eng'])))],
    ['saveRole', (admin) => admin.saveRole(role(onTeam(afterHole('eng'))))],
    [
      'import',
      (admin) =>
        admin.import({
          exportedAt: '',
          policies: [],
          roles: [role(onTeam([Number.POSITIVE_INFINITY, 'eng']))],
          schemaVersion: 1,
        }),
    ],
  ])('%s refuses an operand JSON would write as null, before the adapter', async (_name, write) => {
    const adapter = new Keeps()
    const err = await write(adminOf(adapter)).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
    const { issues } = metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')
    expect(issues[0]).toMatch(/^OPERAND_TYPE_MISMATCH at "(rules|permissions)\[0\]\.conditions\.all\[0\]\.value"$/)
    expect(adapter.handed).toEqual([])
  })

  // 6.0.0 threw the runtime's own DataCloneError for these, with no code and no path.
  it.each<[string, (admin: Admin) => Promise<unknown>, string]>([
    ['savePolicy', (admin) => admin.savePolicy(new Proxy(policy({ all: [isOwner()] }), {})), 'INVALID_TYPE'],
    [
      'saveRole',
      (admin) =>
        admin.saveRole({
          id: 'editor',
          metadata: { cb: () => 1 },
          name: 'Editor',
          permissions: [{ action: 'edit', resource: 'doc' }],
        } as never),
      'INVALID_TYPE at "metadata.cb"',
    ],
    [
      'import',
      (admin) =>
        admin.import({
          exportedAt: '',
          policies: [policy({ all: [new Proxy(isOwner(), {})] })],
          roles: [],
          schemaVersion: 1,
        }),
      'INVALID_TYPE at "rules[0].conditions.all[0]"',
    ],
  ])('%s refuses a row no copy can be made of with its code, before the adapter', async (_name, write, issue) => {
    const adapter = new Keeps()
    const err = await write(adminOf(adapter)).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
    expect(metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED').issues).toEqual([issue])
    expect(adapter.handed).toEqual([])
  })

  it('CONTROL: a plain row reaches the adapter as a copy equal to it', async () => {
    const adapter = new Keeps()
    const admin = adminOf(adapter)
    const p = policy({ all: [isOwner()] })
    const r = role({ all: [isOwner()] })
    await admin.savePolicy(p)
    await admin.saveRole(r)
    expect(adapter.handed).toEqual([p, r])
    expect(adapter.handed[0]).not.toBe(p)
    expect(adapter.handed[1]).not.toBe(r)
  })
})
