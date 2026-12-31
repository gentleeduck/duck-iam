import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { MAX_STORABLE_DEPTH } from '../../../shared/storable'
import { fail, hasIamErrorCode, type IamError, metaOf } from '../../errors'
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

    // SECURITY: the SQL adapters write a grant's attributes as JSON. `risk: Infinity` became `null`, and a nested value
    // made the read drop the whole bag, so a deny on `subject.scopedRoles.0.attributes.risk gte 80` stopped applying.
    it.each<[string, unknown, string]>([
      ['Infinity', { risk: Infinity }, 'not-finite'],
      ['a nested value', { risk: 99, teams: [{ id: 't1' }] }, 'not-storable'],
      ['a class instance', new Date(0), 'not-plain'],
      ['a list', [1], 'not-object'],
    ])('refuses grant attributes holding %s on assignRole and assignRoles', async (_what, attributes, reason) => {
      const { adapter, engine } = buildEngine()
      const assign = vi.spyOn(adapter, 'assignRole')
      const opts = { attributes } as never
      expect(await attributesParamInvalid(engine.admin.assignRole('user-1', 'editor', 'org-1', opts))).toMatchObject({
        reason,
      })
      const rows = [
        { roleId: 'editor', subjectId: 'user-2' },
        { opts, roleId: 'editor', scope: 'org-1', subjectId: 'user-1' },
      ]
      expect(await attributesParamInvalid(engine.admin.assignRoles(rows))).toMatchObject({ reason })
      expect(assign).not.toHaveBeenCalled()
      expect(await adapter.getSubjectRoles('user-2')).toEqual([])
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
    ])('%s says what is wrong and where, never what was sent', async (name, write, found) => {
      const said = (found as IamValidate.IResult).issues.filter((issue) => issue.type === 'error')
      expect(said.filter((issue) => issue.message.includes(SENT)).length).toBeGreaterThan(2)

      const err = await write(buildEngine().engine.admin).then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
      const { issues } = metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')
      // An import names the row by its place in the snapshot.
      const at = name === 'import' ? 'policies[0].' : ''
      expect(issues).toEqual(said.map((issue) => `${issue.code} at "${at}${issue.path}"`))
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

    // SECURITY: the cap counted one call's keys and the write merges, so calls of 256 new keys each grew one subject's
    // bag without bound, and every check of that subject walked it.
    it('rejects a call whose merge with the stored bag passes 256 keys, and writes nothing', async () => {
      const { adapter, engine } = buildEngine()
      const bag = (from: number, keys: number) =>
        Object.fromEntries(Array.from({ length: keys }, (_, i) => [`k${from + i}`, i]))
      await engine.admin.setAttributes('user-1', bag(0, 200))
      const meta = await attributesParamInvalid(engine.admin.setAttributes('user-1', bag(200, 57)))
      expect(meta).toEqual({ count: 257, reason: 'too-many-keys' })
      expect(Object.keys(await adapter.getSubjectAttributes('user-1'))).toHaveLength(200)
    })

    // SECURITY: a bag already past the cap, stored before it or by a race, refused every call, so a write that takes
    // access away, as `suspended: true` on a key it holds, or a clear, could not land.
    it('on a bag already past the cap, writes a key it holds, and refuses only a new one', async () => {
      const { adapter, engine } = buildEngine()
      const stored = Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`k${i}`, i]))
      adapter.getSubjectAttributes = async () => ({ ...stored })
      const write = vi.spyOn(adapter, 'setSubjectAttributes')

      await engine.admin.setAttributes('user-1', { k5: 'suspended', k6: null })
      const meta = await attributesParamInvalid(engine.admin.setAttributes('user-1', { k400: true }))
      expect([write.mock.calls.length, meta]).toEqual([1, { count: 301, reason: 'too-many-keys' }])
    })

    // A bag the store cannot read is repaired by writing it; refused for the read, it could no longer be.
    it('writes over a stored bag the store reads as corrupt, counting only the call', async () => {
      const { adapter, engine } = buildEngine()
      const read = adapter.getSubjectAttributes.bind(adapter)
      const corrupt = fail('IAM_ATTRIBUTES_CORRUPT', { adapter: 'memory', reason: 'parse-failed', subjectId: 'user-1' })
      adapter.getSubjectAttributes = vi.fn().mockRejectedValueOnce(corrupt).mockImplementation(read)

      await engine.admin.setAttributes('user-1', { suspended: true })
      expect(await adapter.getSubjectAttributes('user-1')).toEqual({ suspended: true })
    })

    it('CONTROL: refuses the call where the stored bag cannot be read for another reason', async () => {
      const { adapter, engine } = buildEngine()
      adapter.getSubjectAttributes = async () => {
        throw new Error('connection reset')
      }
      await expect(engine.admin.setAttributes('user-1', { suspended: true })).rejects.toThrow('connection reset')
    })

    it('CONTROL: writes again, or clears, keys of a full bag', async () => {
      const { adapter, engine } = buildEngine()
      const bag = (from: number, keys: number) =>
        Object.fromEntries(Array.from({ length: keys }, (_, i) => [`k${from + i}`, i]))
      await engine.admin.setAttributes('user-1', bag(0, 256))
      await engine.admin.setAttributes('user-1', { ...bag(0, 100), k0: null })
      expect(Object.keys(await adapter.getSubjectAttributes('user-1'))).toHaveLength(256)
    })

    // SECURITY: the file, SQL and Prisma adapters read a bag holding such a value back as corrupt, and the next
    // setAttributes merges onto `{}`, so a deny attribute such as `suspended` written before it is gone.
    it('rejects a value nested past a flat record, at any depth, under the key that holds it', async () => {
      const { adapter, engine } = buildEngine()
      const nested = (depth: number): IamPrimitives.Attributes => {
        let bag: IamPrimitives.Attributes = { leaf: 1 }
        for (let i = 1; i < depth; i++) bag = { in: bag } as IamPrimitives.Attributes
        return bag
      }
      const refused = (bag: IamPrimitives.Attributes) =>
        attributesParamInvalid(engine.admin.setAttributes('user-1', bag))
      expect(await refused(nested(3))).toEqual({ key: 'in', reason: 'not-storable' })
      // Deep enough to overflow a walk that does not stop by itself.
      expect(await refused(nested(50_000))).toEqual({ key: 'in', reason: 'not-storable' })
      const buried = { list: [1, { teams: 't1' }], shallow: 1 } as unknown as IamPrimitives.Attributes
      expect(await refused(buried)).toEqual({ key: 'list', reason: 'not-storable' })
      expect(await adapter.getSubjectAttributes('user-1')).toEqual({})

      // A flat record of scalars is as deep as a value goes.
      await engine.admin.setAttributes('user-1', nested(2))
      expect(await adapter.getSubjectAttributes('user-1')).toEqual(nested(2))
    })

    // SECURITY: every adapter copies a bag's own enumerable fields, so a getter of a class, a `Map`'s entries and a
    // field that is not enumerable were dropped, and a deny that tests one stopped applying after the write.
    it('rejects a bag that is not a plain object, as the adapter would store it without some of its fields', async () => {
      const { adapter, engine } = buildEngine()
      class Profile {
        readonly plan = 'pro'
        get suspended(): boolean {
          return true
        }
      }
      const hidden = Object.defineProperty({ plan: 'pro' }, 'suspended', { enumerable: false, value: true })
      const set = vi.spyOn(adapter, 'setSubjectAttributes')
      for (const bag of [
        new Profile(),
        new Map([['suspended', true]]),
        new Date(),
        Object.create({ suspended: true }),
      ]) {
        expect(await attributesParamInvalid(engine.admin.setAttributes('user-1', bag as never))).toEqual({
          reason: 'not-plain',
        })
      }
      expect(await attributesParamInvalid(engine.admin.setAttributes('user-1', hidden as never))).toEqual({
        reason: 'not-plain',
      })
      expect(set).not.toHaveBeenCalled()

      // CONTROL: a symbol key is left out, as no condition names a field by a symbol, so nothing a deny tests is lost.
      await engine.admin.setAttributes('user-1', { plan: 'pro', [Symbol('orm')]: true } as never)
      expect(await adapter.getSubjectAttributes('user-1')).toEqual({ plan: 'pro' })

      // CONTROL: an object with no prototype is as plain, and a getter of the bag itself is read like a field.
      const bare = Object.assign(Object.create(null), { plan: 'pro' })
      await engine.admin.setAttributes('user-1', bare)
      await engine.admin.setAttributes('user-1', {
        get suspended() {
          return true
        },
      })
      expect(await adapter.getSubjectAttributes('user-1')).toEqual({ plan: 'pro', suspended: true })
    })

    // SECURITY: every store but memory writes a bag as JSON, which writes NaN, Infinity and -Infinity as `null`. A deny
    // on `lockedUntil gt <now>` with `lockedUntil: Infinity`, "locked forever", then stopped applying.
    it.each<[string, unknown]>([
      ['Infinity', Infinity],
      ['-Infinity', -Infinity],
      ['NaN', Number.NaN],
      ['Infinity in a list', [1, Infinity]],
      ['NaN in a record', { ratio: Number.NaN }],
    ])('rejects %s, which JSON keeps as null', async (_what, value) => {
      const { adapter, engine } = buildEngine()
      const meta = await attributesParamInvalid(engine.admin.setAttributes('user-1', { lockedUntil: value } as never))
      expect(meta).toEqual({ key: 'lockedUntil', reason: 'not-finite' })
      expect(await adapter.getSubjectAttributes('user-1')).toEqual({})
    })

    it.each<[string, unknown]>([
      ['undefined', undefined],
      ['a bigint', 10n],
      ['a Date', new Date(0)],
      ['a function', () => true],
      ['a symbol', Symbol('x')],
      ['a list of records', [{ id: 't1' }]],
      ['a list with a hole', [1, , 3]],
      ['a record of a class instance', { at: new Date(0) }],
      ['a record that is a Map', new Map()],
    ])('rejects %s as a value, which no store keeps as it is', async (_what, value) => {
      const { adapter, engine } = buildEngine()
      const meta = await attributesParamInvalid(engine.admin.setAttributes('user-1', { team: value } as never))
      expect(meta).toEqual({ key: 'team', reason: 'not-storable' })
      expect(await adapter.getSubjectAttributes('user-1')).toEqual({})
    })

    it('rejects a `__proto__` own key, as every adapter does', async () => {
      const { engine } = buildEngine()
      const bag = JSON.parse('{"__proto__": {"admin": true}}')
      expect(await attributesParamInvalid(engine.admin.setAttributes('user-1', bag))).toEqual({
        reason: 'forbidden-key',
      })
    })

    it('CONTROL: takes every value a store keeps as it is', async () => {
      const { adapter, engine } = buildEngine()
      const bag = {
        flag: false,
        list: ['a', 1, true, null, -0.5],
        nothing: null,
        number: -1.5,
        prefs: { a: 1, b: 'x', c: null },
        text: 'x\u{1F986}',
      }
      await engine.admin.setAttributes('user-1', bag)
      expect(await adapter.getSubjectAttributes('user-1')).toEqual(bag)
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

  // SECURITY: Postgres, MySQL, SQLite and Redis keep text as UTF-8, where half of a surrogate pair becomes U+FFFD. A grant
  // under such an id is kept under another one, and a policy saved under one replaces what is kept under the same text.
  describe('text that is not well-formed', () => {
    const LONE = 'x\uD800'
    async function refusal(promise: Promise<unknown>) {
      const err = await promise.then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
      return metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')
    }
    function spied() {
      const { adapter, engine } = buildEngine()
      const calls = [
        vi.spyOn(adapter, 'assignRole'),
        vi.spyOn(adapter, 'getSubjectAttributes'),
        vi.spyOn(adapter, 'getSubjectRoles'),
        vi.spyOn(adapter, 'setSubjectAttributes'),
        vi.spyOn(adapter, 'updateAssignmentScope'),
      ]
      return { adapter, calls, engine }
    }
    type Admin = ReturnType<typeof buildEngine>['engine']['admin']

    it.each<[string, string, (admin: Admin) => Promise<unknown>]>([
      ['assignRole', 'subjectId', (admin) => admin.assignRole(LONE, 'editor')],
      ['assignRole', 'roleId', (admin) => admin.assignRole('user-1', 'editor\uDBFF')],
      ['assignRole', 'scope', (admin) => admin.assignRole('user-1', 'editor', 'org\uDC00')],
      [
        'assignRoles',
        'subjectId',
        (admin) =>
          admin.assignRoles([
            { roleId: 'editor', subjectId: 'user-1' },
            { roleId: 'editor', subjectId: LONE },
          ]),
      ],
      [
        'updateAssignmentScope',
        'subjectId',
        (admin) => admin.updateAssignmentScope(LONE, 'editor', undefined, 'org-1'),
      ],
      ['updateAssignmentScope', 'toScope', (admin) => admin.updateAssignmentScope('user-1', 'editor', undefined, LONE)],
      [
        'moveRoleScopes',
        'roleId',
        (admin) => admin.moveRoleScopes([{ roleId: 'editor\uD800', subjectId: 'user-1', toScope: 'org-1' }]),
      ],
      ['setAttributes', 'subjectId', (admin) => admin.setAttributes(LONE, { tier: 'gold' })],
      ['getAttributes', 'subjectId', (admin) => admin.getAttributes(LONE)],
    ])('%s refuses such a %s, and does not ask the adapter', async (_method, name, call) => {
      const { calls, engine } = spied()
      const { issues, kind } = await refusal(call(engine.admin))
      expect(kind).toBe('request')
      expect(issues).toEqual([
        expect.stringMatching(
          new RegExp(
            `^INVALID_TYPE at "${name}": "${name}" must be well-formed text: a store keeps text as UTF-8, where half of a surrogate pair becomes U\\+FFFD, so `,
          ),
        ),
      ])
      for (const adapterCall of calls) expect(adapterCall).not.toHaveBeenCalled()
    })

    const rule = {
      actions: ['read'],
      conditions: { all: [] },
      effect: 'deny',
      id: 'r',
      priority: 1,
      resources: ['post'],
    }
    const policy = { algorithm: 'deny-overrides', id: 'p', name: 'P', rules: [rule] }
    const role = { id: 'r', name: 'R', permissions: [{ action: 'read', resource: 'post' }] }
    const condition = { field: 'subject.id', operator: 'eq', value: 'user-1\uDBFF' }

    it.each<[string, string, string, (admin: Admin) => Promise<unknown>]>([
      ['savePolicy', 'policy', 'id', (admin) => admin.savePolicy({ ...policy, id: 'p\uD800' } as never)],
      [
        'savePolicy',
        'policy',
        'targets.roles[0]',
        (admin) => admin.savePolicy({ ...policy, targets: { roles: ['editor\uD800'] } } as never),
      ],
      [
        'savePolicy',
        'policy',
        'rules[0].conditions.all[0].value',
        (admin) => admin.savePolicy({ ...policy, rules: [{ ...rule, conditions: { all: [condition] } }] } as never),
      ],
      ['saveRole', 'role', 'id', (admin) => admin.saveRole({ ...role, id: 'r\uDC00' } as never)],
      ['saveRole', 'role', 'scope', (admin) => admin.saveRole({ ...role, scope: 'org\uD800' } as never)],
      ['saveRole', 'role', 'inherits[0]', (admin) => admin.saveRole({ ...role, inherits: ['viewer\uDBFF'] } as never)],
      [
        'saveRole',
        'role',
        'permissions[0].scope',
        (admin) =>
          admin.saveRole({ ...role, permissions: [{ action: 'read', resource: 'post', scope: 'org\uDC00' }] } as never),
      ],
      [
        'saveRole',
        'role',
        'permissions[0].conditions.all[0].value',
        (admin) =>
          admin.saveRole({
            ...role,
            permissions: [{ action: 'read', conditions: { all: [condition] }, resource: 'post' }],
          } as never),
      ],
      [
        'import',
        'role',
        'roles[0].id',
        (admin) =>
          admin.import({
            exportedAt: '',
            policies: [policy],
            roles: [{ ...role, id: 'r\uD800' }],
            schemaVersion: 1,
          } as never),
      ],
    ])('%s refuses a %s whose %s is such text, and stores nothing', async (_method, kind, path, write) => {
      const { adapter, engine } = buildEngine()
      const before = [await adapter.listPolicies(), await adapter.listRoles()]
      const refused = await refusal(write(engine.admin))
      expect(refused.kind).toBe(kind)
      // An import names the row by its place in the snapshot, in the path, and not in the message.
      const field = path.replace(/^roles\[0\]\./, '')
      expect(refused.issues).toEqual([
        `INVALID_TYPE at "${path}": "${field}" must be well-formed text: a store keeps text as UTF-8, where half of a ` +
          'surrogate pair becomes U+FFFD or is refused',
      ])
      expect([await adapter.listPolicies(), await adapter.listRoles()]).toEqual(before)
    })

    // SECURITY: `import` writes row by row, so a row refused halfway would leave the rows before it, such as a wider
    // allow without the deny that follows it. Every row is checked before the first write.
    it.each(['merge', 'replace'] as const)(
      'import in %s mode refuses a snapshot with such text in a middle row, and writes nothing',
      async (mode) => {
        const { adapter, engine } = buildEngine()
        const before = [await adapter.listPolicies(), await adapter.listRoles()]
        const save = vi.spyOn(adapter, 'savePolicy')
        const allow = { ...policy, id: 'allow-all', rules: [{ ...rule, effect: 'allow', resources: ['*'] }] }
        const middle = { ...policy, id: 'middle', targets: { roles: ['editor\uD800'] } }
        const deny = { ...policy, id: 'deny-secret', rules: [{ ...rule, resources: ['secret'] }] }
        const refused = await refusal(
          engine.admin.import(
            { exportedAt: '', policies: [allow, middle, deny], roles: [], schemaVersion: 1 } as never,
            { mode },
          ),
        )
        expect(refused.issues).toEqual([
          expect.stringMatching(/^INVALID_TYPE at "policies\[1\]\.targets\.roles\[0\]": /),
        ])
        expect(save).not.toHaveBeenCalled()
        expect([await adapter.listPolicies(), await adapter.listRoles()]).toEqual(before)
      },
    )

    // SECURITY: Postgres `jsonb` and MySQL `JSON` refuse such text, so a description among the rules of a policy failed
    // at the write. `import` writes row by row, so it stopped there, with the allows before it written and the denies
    // after it not. A text column keeps it as U+FFFD, so a name came back as other text. Every row is refused whole.
    it.each<[string, string, (admin: Admin) => Promise<unknown>]>([
      ['saveRole', 'name', (admin) => admin.saveRole({ ...role, name: 'Editor \uD83D' } as never)],
      ['saveRole', 'description', (admin) => admin.saveRole({ ...role, description: 'Cut \uD83D' } as never)],
      ['saveRole', 'metadata.note', (admin) => admin.saveRole({ ...role, metadata: { note: 'v\uDBFF' } } as never)],
      ['saveRole', 'a key of "metadata"', (admin) => admin.saveRole({ ...role, metadata: { 'k\uD800': 1 } } as never)],
      [
        'saveRole',
        'permissions[0].action',
        (admin) => admin.saveRole({ ...role, permissions: [{ action: 'read\uDC00', resource: 'post' }] } as never),
      ],
      ['savePolicy', 'name', (admin) => admin.savePolicy({ ...policy, name: 'Cut \uD83D' } as never)],
      ['savePolicy', 'description', (admin) => admin.savePolicy({ ...policy, description: 'Cut \uD83D' } as never)],
      [
        'savePolicy',
        'rules[0].id',
        (admin) => admin.savePolicy({ ...policy, rules: [{ ...rule, id: 'r\uD800' }] } as never),
      ],
      [
        'savePolicy',
        'rules[0].description',
        (admin) => admin.savePolicy({ ...policy, rules: [{ ...rule, description: 'Cut \uD83D' }] } as never),
      ],
      [
        'savePolicy',
        'rules[0].metadata.note',
        (admin) => admin.savePolicy({ ...policy, rules: [{ ...rule, metadata: { note: '\uDFFF' } }] } as never),
      ],
    ])('%s refuses such text in %s too, which no store keeps as it is', async (_method, where, write) => {
      const { adapter, engine } = buildEngine()
      const before = [await adapter.listPolicies(), await adapter.listRoles()]
      const refused = await refusal(write(engine.admin))
      const at = where.startsWith('a key') ? where.slice('a key of "'.length, -1) : where
      expect(refused.issues).toEqual([
        `INVALID_TYPE at "${at}": ${where.startsWith('a key') ? where : `"${where}"`} must be well-formed text: a ` +
          'store keeps text as UTF-8, where half of a surrogate pair becomes U+FFFD or is refused',
      ])
      expect([await adapter.listPolicies(), await adapter.listRoles()]).toEqual(before)
    })

    // SECURITY: Postgres refuses U+0000 in text and in `jsonb`, so such a row failed at the write, in the middle of an
    // import.
    it.each<[string, string, (admin: Admin) => Promise<unknown>]>([
      ['savePolicy', 'name', (admin) => admin.savePolicy({ ...policy, name: 'a\u0000b' } as never)],
      [
        'savePolicy',
        'rules[0].description',
        (admin) => admin.savePolicy({ ...policy, rules: [{ ...rule, description: 'a\u0000b' }] } as never),
      ],
      [
        'savePolicy',
        'a key of "rules[0].metadata"',
        (admin) => admin.savePolicy({ ...policy, rules: [{ ...rule, metadata: { 'a\u0000b': 1 } }] } as never),
      ],
      ['saveRole', 'scope', (admin) => admin.saveRole({ ...role, scope: 'org\u0000' } as never)],
      ['saveRole', 'metadata.note', (admin) => admin.saveRole({ ...role, metadata: { note: '\u0000' } } as never)],
    ])('%s refuses U+0000 in %s', async (_method, where, write) => {
      const { adapter, engine } = buildEngine()
      const before = [await adapter.listPolicies(), await adapter.listRoles()]
      const refused = await refusal(write(engine.admin))
      const at = where.startsWith('a key') ? where.slice('a key of "'.length, -1) : where
      expect(refused.issues).toEqual([
        `INVALID_TYPE at "${at}": ${where.startsWith('a key') ? where : `"${where}"`} must not hold U+0000, which ` +
          'Postgres refuses in text and in JSON',
      ])
      expect([await adapter.listPolicies(), await adapter.listRoles()]).toEqual(before)
    })

    it('revokeRole, revokeRoles, deleteRole and deletePolicy still reach the adapter, so what such an id holds can go', async () => {
      const { adapter, engine } = buildEngine()
      const revoke = vi.spyOn(adapter, 'revokeRole')
      const deleteRole = vi.spyOn(adapter, 'deleteRole')
      const deletePolicy = vi.spyOn(adapter, 'deletePolicy')
      await engine.admin.revokeRole(LONE, 'editor')
      await engine.admin.revokeRole('user-1', 'editor\uD800', 'org\uDBFF')
      await engine.admin.revokeRoles([{ roleId: 'editor', subjectId: LONE }])
      await engine.admin.deleteRole('editor\uD800')
      await engine.admin.deletePolicy('p\uD800')
      expect(revoke.mock.calls.map((call) => call.slice(0, 3))).toEqual([
        [LONE, 'editor', undefined],
        ['user-1', 'editor\uD800', 'org\uDBFF'],
        [LONE, 'editor', undefined],
      ])
      expect([deleteRole.mock.calls[0]?.[0], deletePolicy.mock.calls[0]?.[0]]).toEqual(['editor\uD800', 'p\uD800'])
    })

    it('a whole surrogate pair is well-formed text, and is taken', async () => {
      const { adapter, engine } = buildEngine()
      await engine.admin.saveRole({ ...role, id: 'r\uD83D\uDE00', name: 'Smile \uD83D\uDE00' } as never)
      await engine.admin.assignRole('user-\uD83D\uDE00', 'r\uD83D\uDE00', 'org-\uD83D\uDE00')
      await engine.admin.setAttributes('user-\uD83D\uDE00', { mood: '\uD83D\uDE00' })
      expect(await adapter.getSubjectScopedRoles('user-\uD83D\uDE00')).toEqual([
        { role: 'r\uD83D\uDE00', scope: 'org-\uD83D\uDE00' },
      ])
    })
  })

  // SECURITY: bun:sqlite drops a U+FEFF or U+FFFE at the start of a text it binds, so a grant to `\uFEFFbob` was kept as
  // one to bob. Node's node:sqlite reads a text only up to U+0000, so a grant at `acme\u0000x` was read back as one at
  // `acme`, and honored there. Postgres refuses U+0000.
  describe('text holding U+0000, or starting with U+FEFF or U+FFFE', () => {
    async function refusal(promise: Promise<unknown>) {
      const err = await promise.then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
      return metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')
    }
    type Admin = ReturnType<typeof buildEngine>['engine']['admin']

    it.each<[string, string, (admin: Admin) => Promise<unknown>]>([
      ['assignRole', 'subjectId', (admin) => admin.assignRole('\uFEFFbob', 'editor')],
      ['assignRole', 'roleId', (admin) => admin.assignRole('bob', 'editor\u0000')],
      ['assignRole', 'scope', (admin) => admin.assignRole('bob', 'editor', 'acme\u0000x')],
      [
        'assignRoles',
        'scope',
        (admin) => admin.assignRoles([{ roleId: 'editor', scope: '\uFFFEacme', subjectId: 'bob' }]),
      ],
      [
        'updateAssignmentScope',
        'toScope',
        (admin) => admin.updateAssignmentScope('bob', 'editor', undefined, 'a\u0000'),
      ],
      [
        'moveRoleScopes',
        'toScope',
        (admin) => admin.moveRoleScopes([{ roleId: 'editor', subjectId: 'bob', toScope: '\uFEFFacme' }]),
      ],
      ['setAttributes', 'subjectId', (admin) => admin.setAttributes('bob\u0000', { tier: 'gold' })],
      ['getAttributes', 'subjectId', (admin) => admin.getAttributes('\uFFFEbob')],
    ])('%s refuses it in a %s with its own message, and does not ask the adapter', async (_method, name, call) => {
      const { adapter, engine } = buildEngine()
      const calls = [
        vi.spyOn(adapter, 'assignRole'),
        vi.spyOn(adapter, 'getSubjectAttributes'),
        vi.spyOn(adapter, 'getSubjectScopedRoles'),
        vi.spyOn(adapter, 'setSubjectAttributes'),
        vi.spyOn(adapter, 'updateAssignmentScope'),
      ]
      const { issues, kind } = await refusal(call(engine.admin))
      expect(kind).toBe('request')
      expect(issues).toEqual([
        expect.stringMatching(
          new RegExp(
            `^INVALID_TYPE at "${name}": "${name}" must not hold U\\+0000 or start with U\\+FEFF or U\\+FFFE: Node's node:sqlite reads a text only up to U\\+0000, which Postgres refuses, and bun:sqlite drops a U\\+FEFF or U\\+FFFE at its start, so `,
          ),
        ),
      ])
      for (const adapterCall of calls) expect(adapterCall).not.toHaveBeenCalled()
    })

    const policy = { algorithm: 'deny-overrides', id: 'p', name: 'P', rules: [] }
    const role = { id: 'r', name: 'R', permissions: [{ action: 'read', resource: 'post' }] }
    it.each<[string, string, string, (admin: Admin) => Promise<unknown>]>([
      ['savePolicy', 'policy', 'id', (admin) => admin.savePolicy({ ...policy, id: '\uFEFFp' } as never)],
      ['saveRole', 'role', 'id', (admin) => admin.saveRole({ ...role, id: '\uFFFEr' } as never)],
      ['saveRole', 'role', 'scope', (admin) => admin.saveRole({ ...role, scope: '\uFEFForg' } as never)],
    ])(
      '%s refuses a %s whose %s starts with U+FEFF or U+FFFE, and stores nothing',
      async (_method, kind, path, write) => {
        const { adapter, engine } = buildEngine()
        const before = [await adapter.listPolicies(), await adapter.listRoles()]
        const refused = await refusal(write(engine.admin))
        expect(refused.kind).toBe(kind)
        expect(refused.issues).toEqual([
          `INVALID_TYPE at "${path}": "${path}" must not start with U+FEFF or U+FFFE: bun:sqlite drops one there, so ` +
            'the row would be kept as another',
        ])
        expect([await adapter.listPolicies(), await adapter.listRoles()]).toEqual(before)
      },
    )

    it('revokes and the scope a move starts from are lookups, so what 6.0.0 granted that way can go', async () => {
      const { adapter, engine } = buildEngine()
      const revoke = vi.spyOn(adapter, 'revokeRole')
      const move = vi.spyOn(adapter, 'updateAssignmentScope')
      await engine.admin.revokeRole('\uFEFFbob', 'editor', 'acme\u0000x')
      await engine.admin.revokeRoles([{ roleId: 'editor\u0000', subjectId: 'bob', scope: '\uFFFEacme' }])
      await engine.admin.updateAssignmentScope('bob', 'editor', 'acme\u0000x', 'acme')
      expect(revoke.mock.calls.map((call) => call.slice(0, 3))).toEqual([
        ['\uFEFFbob', 'editor', 'acme\u0000x'],
        ['bob', 'editor\u0000', '\uFFFEacme'],
      ])
      expect(move.mock.calls.map((call) => call.slice(0, 4))).toEqual([['bob', 'editor', 'acme\u0000x', 'acme']])
    })

    // Every driver keeps a U+FEFF or U+FFFE past the start.
    it('CONTROL: U+FEFF past the start, U+FFFD, U+FEFE and other controls are taken', async () => {
      const { adapter, engine } = buildEngine()
      await engine.admin.assignRole('\uFFFDbob', 'editor', 'acme\uFEFE')
      await engine.admin.assignRole('b\uFEFFob', 'editor', 'ac\uFFFEme')
      await engine.admin.setAttributes('bob\u0001', { tier: '\uFEFFgold' })
      await engine.admin.saveRole({ ...role, id: 'r\uFEFF', scope: 'org\uFFFE' } as never)
      expect(await adapter.getSubjectScopedRoles('\uFFFDbob')).toEqual([{ role: 'editor', scope: 'acme\uFEFE' }])
      expect(await adapter.getSubjectScopedRoles('b\uFEFFob')).toEqual([{ role: 'editor', scope: 'ac\uFFFEme' }])
      expect(await adapter.getSubjectAttributes('bob\u0001')).toEqual({ tier: '\uFEFFgold' })
    })
  })

  // SECURITY: `import` writes row by row. A row the SQL schemas refuse stopped it halfway, with the allows before it
  // written and the denies after it not. A value a store keeps as another can turn a deny into one that never applies.
  // Each is refused before the first write, and only on a write: a row 6.0.0 stored that way is still read.
  describe('a value a store refuses or keeps as another', () => {
    const rule = {
      actions: ['read'],
      conditions: { all: [] },
      effect: 'deny',
      id: 'r',
      priority: 1,
      resources: ['post'],
    }
    const policy = { algorithm: 'deny-overrides', id: 'p', name: 'P', rules: [rule] }
    const role = { id: 'r', name: 'R', permissions: [{ action: 'read', resource: 'post' }] }
    const level = (value: unknown) => ({ all: [{ field: 'subject.attributes.level', operator: 'lt', value }] })
    const VERSION = 'must be a whole number from 1 to 2147483647, which the SQL stores keep in an integer column'
    const NAME = 'must be text with a character other than white space, which the SQL stores refuse'
    const SCOPE = 'must hold a character other than white space, which the SQL stores refuse'
    const FINITE = 'must be a finite number: a store keeps a row as JSON, where NaN and Infinity become null'
    const CASES: [what: string, kind: 'policy' | 'role', issue: string, row: object][] = [
      ['a version of 0', 'policy', `INVALID_TYPE at "version": "version" ${VERSION}`, { ...policy, version: 0 }],
      ['a version of 1.5', 'policy', `INVALID_TYPE at "version": "version" ${VERSION}`, { ...policy, version: 1.5 }],
      [
        'a version of 2^31',
        'policy',
        `INVALID_TYPE at "version": "version" ${VERSION}`,
        { ...policy, version: 2 ** 31 },
      ],
      [
        'a version of NaN',
        'policy',
        `INVALID_TYPE at "version": "version" ${VERSION}`,
        { ...policy, version: Number.NaN },
      ],
      ['a name of white space', 'policy', `MISSING_FIELD at "name": "name" ${NAME}`, { ...policy, name: ' \t' }],
      ['a name of U+0085', 'policy', `MISSING_FIELD at "name": "name" ${NAME}`, { ...policy, name: '\u0085' }],
      ['a name of U+00A0', 'policy', `MISSING_FIELD at "name": "name" ${NAME}`, { ...policy, name: '\u00a0' }],
      // `validateRole` refuses a role's name first, and an admin write leaves a validator's message out.
      ['a name of white space', 'role', 'MISSING_FIELD at "name"', { ...role, name: ' ' }],
      ['an empty name', 'role', 'MISSING_FIELD at "name"', { ...role, name: '' }],
      ['no name', 'role', 'MISSING_FIELD at "name"', { ...role, name: undefined }],
      ['a name that is a number', 'role', 'MISSING_FIELD at "name"', { ...role, name: 5 }],
      ['a scope of white space', 'role', `INVALID_TYPE at "scope": "scope" ${SCOPE}`, { ...role, scope: ' ' }],
      [
        'a condition value of Infinity',
        'policy',
        'OPERAND_TYPE_MISMATCH at "rules[0].conditions.all[0].value"',
        { ...policy, rules: [{ ...rule, conditions: level(Number.POSITIVE_INFINITY) }] },
      ],
      [
        'a condition value of NaN',
        'policy',
        'OPERAND_TYPE_MISMATCH at "rules[0].conditions.all[0].value"',
        { ...policy, rules: [{ ...rule, conditions: level(Number.NaN) }] },
      ],
      [
        'rule metadata of -Infinity',
        'policy',
        `INVALID_TYPE at "rules[0].metadata.n": "rules[0].metadata.n" ${FINITE}`,
        { ...policy, rules: [{ ...rule, metadata: { n: Number.NEGATIVE_INFINITY } }] },
      ],
      [
        'a permission condition value of NaN',
        'role',
        'OPERAND_TYPE_MISMATCH at "permissions[0].conditions.all[0].value"',
        { ...role, permissions: [{ action: 'read', conditions: level(Number.NaN), resource: 'post' }] },
      ],
    ]

    it.each(CASES)('a save refuses %s in a %s, and stores nothing', async (_what, kind, issue, row) => {
      const { adapter, engine } = buildEngine()
      const before = [await adapter.listPolicies(), await adapter.listRoles()]
      const save = kind === 'policy' ? engine.admin.savePolicy(row as never) : engine.admin.saveRole(row as never)
      const err = await save.then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')).toEqual({
        issues: [issue],
        kind,
      })
      expect([await adapter.listPolicies(), await adapter.listRoles()]).toEqual(before)
    })

    it.each(['merge', 'replace'] as const)('import in %s mode refuses each before its first write', async (mode) => {
      for (const [, kind, issue, row] of CASES) {
        const { adapter, engine } = buildEngine()
        await adapter.savePolicy({ ...policy, id: 'deny-old' } as never)
        const before = [await adapter.listPolicies(), await adapter.listRoles()]
        const writes = [
          vi.spyOn(adapter, 'savePolicy'),
          vi.spyOn(adapter, 'saveRole'),
          vi.spyOn(adapter, 'deletePolicy'),
          vi.spyOn(adapter, 'deleteRole'),
        ]
        const allow = { ...policy, id: 'allow-all', rules: [{ ...rule, effect: 'allow', resources: ['*'] }] }
        const snapshot = {
          exportedAt: '',
          policies: kind === 'policy' ? [allow, row] : [allow],
          roles: kind === 'role' ? [role, { ...row, id: 'r2' }] : [role],
          schemaVersion: 1,
        }
        const err = await engine.admin.import(snapshot as never, { mode }).then(
          () => undefined,
          (e: unknown) => e,
        )
        // An import names the row by its place in the snapshot: the second policy or role.
        const at = kind === 'policy' ? 'policies[1]' : 'roles[1]'
        expect(metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')).toEqual({
          issues: [issue.replace(/ at "([^"]*)"/, ` at "${at}.$1"`)],
          kind,
        })
        for (const write of writes) expect(write).not.toHaveBeenCalled()
        expect([await adapter.listPolicies(), await adapter.listRoles()]).toEqual(before)
      }
    })

    it('CONTROL: a version of 1 or 2147483647, a one-letter name, -0 and a whole surrogate pair are taken', async () => {
      const { adapter, engine } = buildEngine()
      await engine.admin.savePolicy({ ...policy, version: 1 } as never)
      await engine.admin.savePolicy({ ...policy, id: 'p2', name: 'x', version: 2147483647 } as never)
      await engine.admin.saveRole({ ...role, name: ' x ', scope: 'org\u{1F986}' } as never)
      const zero = { ...rule, conditions: level(-0), metadata: { n: 1e308 } }
      await engine.admin.savePolicy({ ...policy, id: 'p3', rules: [zero] } as never)
      expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['p', 'p2', 'p3'])
      expect((await adapter.getRole('r'))?.scope).toBe('org\u{1F986}')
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
    expect(issues[0]).toMatch(
      /^INVALID_TYPE at "(policies\[0\]\.)?(rules|permissions)\[0\]\.conditions\.all\[0\]\.field"$/,
    )
    expect(adapter.handed).toEqual([])
  })

  // SECURITY: on Node a copy of a row nested about 2,200 levels deep overflows the stack, and on Bun JSON does at about
  // 40,000. So a `metadata` that deep, a few kB of JSON, threw a bare RangeError, which a server's admin route answers
  // with a 500, not a 400. It is refused with a code and the path of the value.
  const nestedMetadata = (levels: number) => {
    let value: Record<string, unknown> = { leaf: true }
    for (let i = 0; i < levels; i++) value = { a: value }
    return value
  }
  const ruleWith = (metadata: unknown) =>
    ({
      algorithm: 'deny-overrides',
      id: 'p1',
      name: 'P',
      rules: [
        {
          actions: ['edit'],
          conditions: { all: [] },
          effect: 'allow',
          id: 'r1',
          metadata,
          priority: 1,
          resources: ['doc'],
        },
      ],
    }) as never
  const roleWith = (metadata: unknown) => ({ ...(role({ all: [] }) as object), metadata }) as never

  it.each<[string, string, (admin: Admin, metadata: unknown) => Promise<unknown>]>([
    ['savePolicy', 'rules[0].metadata', (admin, metadata) => admin.savePolicy(ruleWith(metadata))],
    ['saveRole', 'metadata', (admin, metadata) => admin.saveRole(roleWith(metadata))],
    [
      'import',
      'policies[0].rules[0].metadata',
      (admin, metadata) =>
        admin.import({ exportedAt: '', policies: [ruleWith(metadata)], roles: [], schemaVersion: 1 }),
    ],
  ])('%s refuses metadata nested past what a copy can hold, with a code and the path', async (_name, path, write) => {
    const adapter = new Keeps()
    const err = await write(adminOf(adapter), nestedMetadata(100_000)).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
    const { issues } = metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')
    expect(issues).toEqual([`LIMIT_EXCEEDED at "${path}"`])
    expect(adapter.handed).toEqual([])
  })

  it("the memory adapter's own savePolicy and saveRole refuse it too, and say why", async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>()
    for (const save of [
      () => adapter.savePolicy(ruleWith(nestedMetadata(100_000))),
      () => adapter.saveRole(roleWith(nestedMetadata(100_000))),
    ]) {
      const err = await save().then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
      const { issues } = metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')
      expect(issues).toEqual([
        expect.stringMatching(/^LIMIT_EXCEEDED at "(rules\[0\]\.)?metadata": is nested too deep /),
      ])
    }
    expect([await adapter.listPolicies(), await adapter.listRoles()]).toEqual([[], []])
  })

  // The policy is the first level, its rules the second, the rule the third, and `nestedMetadata(n)` adds n + 1: 96
  // makes a row 100 levels deep, the most MySQL keeps.
  it('CONTROL: a row 100 levels deep is saved as it is', async () => {
    expect(MAX_STORABLE_DEPTH).toBe(100)
    const adapter = new Keeps()
    await adminOf(adapter).savePolicy(ruleWith(nestedMetadata(96)))
    expect(adapter.handed).toHaveLength(1)
  })

  it('a row 101 levels deep is refused before the adapter is handed it', async () => {
    const adapter = new Keeps()
    const err = await adminOf(adapter)
      .savePolicy(ruleWith(nestedMetadata(97)))
      .then(
        () => undefined,
        (e: unknown) => e,
      )
    expect(metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED').issues).toEqual([
      expect.stringMatching(/^LIMIT_EXCEEDED at "rules\[0\]\.metadata": is nested too deep /),
    ])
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
    expect(issues[0]).toMatch(
      /^OPERAND_TYPE_MISMATCH at "((policies|roles)\[0\]\.)?(rules|permissions)\[0\]\.conditions\.all\[0\]\.value"$/,
    )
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
      'INVALID_TYPE at "policies[0].rules[0].conditions.all[0]"',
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
