import { describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode } from '../../../core/errors'
import { IamFile, IamFileAdapter } from '../index'

async function rejectsWithCode(
  p: Promise<unknown>,
  code:
    | 'IAM_FILE_ASSIGNMENTS_CORRUPT'
    | 'IAM_ATTRIBUTES_CORRUPT'
    | 'IAM_FILE_STORE_FIELD_INVALID'
    | 'IAM_FILE_STORE_CORRUPT',
): Promise<boolean> {
  const err = await p.then(
    () => undefined,
    (e: unknown) => e,
  )
  return hasIamErrorCode(err, code)
}

type Action = 'read' | 'write'
type Resource = 'post'
type Role = 'viewer' | 'editor'
type Scope = 'org-1'

function makeFs(initial: string): IamFile.IFS {
  const files = new Map<string, string>([['/store.json', initial]])
  return {
    async readFile(p: string) {
      const v = files.get(p)
      if (v == null) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      return v
    },
    async writeFile(p: string, d: string) {
      files.set(p, d)
    },
    async mkdir() {},
  }
}

async function makeAdapter(
  raw: unknown,
): Promise<{ adapter: IamFileAdapter<Action, Resource, Role, Scope>; errors: string[] }> {
  const errors: string[] = []
  const fs = makeFs(JSON.stringify(raw))
  const adapter = new IamFileAdapter<Action, Resource, Role, Scope>({
    path: '/store.json',
    fs,
    rootDir: '/',
    onPolicyError: (err) => {
      errors.push(err.message)
    },
  })
  return { adapter, errors }
}

describe('IamFileAdapter malformed assignments/attributes', () => {
  it('refuses to read an individual assignment row whose value is a string', async () => {
    const { adapter, errors } = await makeAdapter({
      assignments: {
        'user-good': [{ role: 'editor' }],
        'user-bad': 'admin', // <- string, not array
      },
    })
    expect(await adapter.getSubjectRoles('user-good')).toEqual(['editor'])
    expect(await rejectsWithCode(adapter.getSubjectRoles('user-bad'), 'IAM_FILE_ASSIGNMENTS_CORRUPT')).toBe(true)
    expect(errors.some((e) => e.includes('user-bad'))).toBe(true)
  })

  // These three used to assert the opposite, on the premise that keeping the readable grants "never grants more
  // than the file asks". It does: a policy with `targets.roles` stops applying when the grant it names goes
  // missing, so its deny stops firing. `file-corrupt-assignments.test.ts` drives that through a real engine.
  it("refuses the row rather than keeping the subject's readable grants", async () => {
    const { adapter, errors } = await makeAdapter({
      assignments: {
        'user-bad': [{ role: 'editor' }, null, { role: 'viewer' }],
      },
    })
    expect(await rejectsWithCode(adapter.getSubjectRoles('user-bad'), 'IAM_FILE_ASSIGNMENTS_CORRUPT')).toBe(true)
    expect(errors.some((e) => e.includes('user-bad'))).toBe(true)
  })

  it('reports each malformed entry with its index', async () => {
    const { adapter, errors } = await makeAdapter({
      assignments: {
        'user-bad': [{ role: 'editor' }, null, { role: 42 }],
      },
    })
    expect(await rejectsWithCode(adapter.getSubjectRoles('user-bad'), 'IAM_FILE_ASSIGNMENTS_CORRUPT')).toBe(true)
    expect(errors.some((e) => e.includes('[1]'))).toBe(true)
    expect(errors.some((e) => e.includes('[2]'))).toBe(true)
  })

  // The loader refuses an empty scope, so the write path must not persist one.
  it('refuses to write an empty scope, so the store stays loadable', async () => {
    const { adapter } = await makeAdapter({ assignments: {} })
    // The generic refuses `''`; this runtime guard is for data that bypassed a typed call site.
    const emptyScope: Scope = JSON.parse('""')
    await expect(adapter.assignRole('u1', 'editor', emptyScope)).rejects.toThrow('IAM_SCOPE_INVALID')
  })

  it('refuses a row whose entry has a non-string role', async () => {
    const { adapter, errors } = await makeAdapter({
      assignments: {
        'user-bad': [{ role: 42 }],
      },
    })
    expect(await rejectsWithCode(adapter.getSubjectRoles('user-bad'), 'IAM_FILE_ASSIGNMENTS_CORRUPT')).toBe(true)
    expect(errors.some((e) => e.includes('missing/non-string role'))).toBe(true)
  })

  it('accepts well-formed assignments with + without scope', async () => {
    const { adapter, errors } = await makeAdapter({
      assignments: {
        u1: [{ role: 'editor' }, { role: 'viewer', scope: 'org-1' }],
      },
    })
    // getSubjectRoles is unscoped-only; scoped assignments surface via getSubjectScopedRoles.
    expect(await adapter.getSubjectRoles('u1')).toEqual(['editor'])
    expect(await adapter.getSubjectScopedRoles('u1')).toEqual([{ role: 'viewer', scope: 'org-1' }])
    expect(errors).toHaveLength(0)
  })

  it('drops an individual attributes row that is a string', async () => {
    const { adapter, errors } = await makeAdapter({
      attributes: {
        'user-good': { tier: 'pro' },
        'user-bad': 'evil',
      },
    })
    expect(await adapter.getSubjectAttributes('user-good')).toEqual({ tier: 'pro' })
    // Corruption != empty: `{}` would silently strip ABAC. Matches redis/http.
    expect(await rejectsWithCode(adapter.getSubjectAttributes('user-bad'), 'IAM_ATTRIBUTES_CORRUPT')).toBe(true)
    expect(errors.some((e) => e.includes('user-bad'))).toBe(true)
  })

  // Merged onto `{}`, the write would have dropped whatever the row held; it is repaired by hand.
  it('refuses an admin write onto an attributes row that is no object', async () => {
    const { adapter } = await makeAdapter({ attributes: { 'user-bad': 'evil' } })
    expect(
      await rejectsWithCode(adapter.setSubjectAttributes('user-bad', { tier: 'pro' }), 'IAM_ATTRIBUTES_CORRUPT'),
    ).toBe(true)
    expect(await rejectsWithCode(adapter.getSubjectAttributes('user-bad'), 'IAM_ATTRIBUTES_CORRUPT')).toBe(true)
  })

  it('accepts well-formed attributes rows', async () => {
    const { adapter, errors } = await makeAdapter({
      attributes: {
        u1: { tier: 'pro', verified: true, level: 5 },
      },
    })
    expect(await adapter.getSubjectAttributes('u1')).toEqual({ tier: 'pro', verified: true, level: 5 })
    expect(errors).toHaveLength(0)
  })

  it('drops array as an inner attributes row', async () => {
    const { adapter, errors } = await makeAdapter({
      attributes: {
        'user-bad': ['tier', 'pro'],
      },
    })
    expect(await rejectsWithCode(adapter.getSubjectAttributes('user-bad'), 'IAM_ATTRIBUTES_CORRUPT')).toBe(true)
    expect(errors.some((e) => e.includes('user-bad'))).toBe(true)
  })

  // A corrupt root field is refused, not read as empty: that would drop every deny the store holds, or every role and
  // attribute a deny looks at.
  it.each([
    ['policies', []],
    ['policies', 'oops'],
    ['roles', 'oops'],
    ['assignments', []],
    ['assignments', [{ role: 'editor' }]],
    ['assignments', 'oops'],
    ['attributes', [{ tier: 'pro' }]],
    ['attributes', 0],
  ])('refuses the store when %s is %j', async (field, value) => {
    const { adapter } = await makeAdapter({ [field]: value })
    const reads = [
      adapter.listPolicies(),
      adapter.listRoles(),
      adapter.getSubjectRoles('u1'),
      adapter.getSubjectScopedRoles('u1'),
      adapter.getSubjectAttributes('u1'),
    ]
    for (const read of reads) expect(await rejectsWithCode(read, 'IAM_FILE_STORE_FIELD_INVALID')).toBe(true)
  })

  it('refuses to load a store whose root is not an object', async () => {
    const { adapter, errors } = await makeAdapter([])
    expect(await rejectsWithCode(adapter.listPolicies(), 'IAM_FILE_STORE_CORRUPT')).toBe(true)
    expect(errors).toHaveLength(1)
  })

  it('missing fields default to {} (forward-compat-friendly)', async () => {
    const { adapter, errors } = await makeAdapter({ policies: {}, roles: {} })
    expect(await adapter.getSubjectRoles('any')).toEqual([])
    expect(await adapter.getSubjectAttributes('any')).toEqual({})
    expect(errors).toHaveLength(0)
  })

  describe('prototype-pollution defense', () => {
    it('returns empty roles for subjectId="__proto__" (no Object.prototype leak)', async () => {
      const { adapter, errors } = await makeAdapter({
        assignments: { u1: [{ role: 'editor' }] },
      })
      expect(await adapter.getSubjectRoles('__proto__')).toEqual([])
      expect(await adapter.getSubjectScopedRoles('__proto__')).toEqual([])
      expect(errors).toHaveLength(0)
    })

    it('returns empty attributes for subjectId="__proto__"', async () => {
      const { adapter, errors } = await makeAdapter({
        attributes: { u1: { tier: 'pro' } },
      })
      expect(await adapter.getSubjectAttributes('__proto__')).toEqual({})
      expect(await adapter.getSubjectAttributes('constructor')).toEqual({})
      expect(errors).toHaveLength(0)
    })

    it('setSubjectAttributes with id="__proto__" does not pollute Object.prototype', async () => {
      const { adapter } = await makeAdapter({})
      await adapter.setSubjectAttributes('__proto__', { polluted: true })
      const probe: Record<string, unknown> = {}
      expect((probe as { polluted?: unknown }).polluted).toBeUndefined()
    })

    it('returns null policy for id="__proto__"', async () => {
      // A complete row on purpose: an unparseable one is refused, so the prototype-key lookup would never run.
      const { adapter } = await makeAdapter({
        policies: { 'p-real': { algorithm: 'deny-overrides', id: 'p-real', name: 'Real', rules: [] } },
      })
      expect((await adapter.listPolicies()).map((x) => x.id)).toEqual(['p-real'])
      expect(await adapter.getPolicy('__proto__')).toBeNull()
      expect(await adapter.getPolicy('constructor')).toBeNull()
    })
  })
})

// A Windows editor saves UTF-8 with a byte-order mark, which JSON.parse refuses, so the store failed every check.
describe('IamFileAdapter store saved with a byte-order mark', () => {
  const store = { roles: { viewer: { id: 'viewer', name: 'Viewer', permissions: [] } } }

  it('reads a store that starts with one U+FEFF', async () => {
    const adapter = new IamFileAdapter({
      fs: makeFs(`\ufeff${JSON.stringify(store)}`),
      path: '/store.json',
      rootDir: '/',
    })
    expect((await adapter.listRoles()).map((r) => r.id)).toEqual(['viewer'])
  })

  it('still refuses a store with two, and says a BOM or UTF-16 may be the cause', async () => {
    const errors: string[] = []
    const adapter = new IamFileAdapter({
      fs: makeFs(`\ufeff\ufeff${JSON.stringify(store)}`),
      onPolicyError: (err) => {
        errors.push(err.message)
      },
      path: '/store.json',
      rootDir: '/',
    })
    expect(await rejectsWithCode(adapter.listRoles(), 'IAM_FILE_STORE_CORRUPT')).toBe(true)
    expect(errors.join('\n')).toMatch(/a BOM or UTF-16/)
  })
})

// JSON.parse keeps the later of two equal keys, so a grant appended below an old suspension lifted it with no report,
// and the next write erased the lost entry from disk.
describe('IamFileAdapter store with a duplicate key', () => {
  const role = '{"id":"viewer","name":"Viewer","permissions":[]}'
  const open = (raw: string) => {
    const errors: string[] = []
    const adapter = new IamFileAdapter({
      fs: makeFs(raw),
      onPolicyError: (err) => {
        errors.push(err.message)
      },
      path: '/store.json',
      rootDir: '/',
    })
    return { adapter, errors }
  }
  const corrupt = async (raw: string, key: string) => {
    const { adapter, errors } = open(raw)
    const err = await adapter.getSubjectAttributes('alice').then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_FILE_STORE_CORRUPT') && err.meta).toEqual({
      got: 'duplicate key',
      path: '/store.json',
      reason: 'parse-failed',
    })
    expect(errors.join('\n')).toContain(`duplicate key ${JSON.stringify(key)}`)
  }

  it('refuses a subject listed twice in attributes, the later one lifting a suspension', async () => {
    await corrupt('{"attributes":{"alice":{"suspended":true},"alice":{"tier":"gold"}}}', 'alice')
  })

  it('refuses a subject listed twice in assignments', async () => {
    await corrupt(`{"roles":{"viewer":${role}},"assignments":{"alice":[],"alice":[{"role":"viewer"}]}}`, 'alice')
  })

  it('refuses a key twice inside a row', async () => {
    await corrupt(
      '{"policies":{"p":{"id":"p","name":"p","algorithm":"deny-overrides","rules":[{"id":"r","effect":"deny","effect":"allow","priority":1,"actions":["read"],"resources":["post"],"conditions":{"all":[]}}]}}}',
      'effect',
    )
  })

  it('refuses a top-level key twice', async () => {
    await corrupt(`{"roles":{"viewer":${role}},"roles":{}}`, 'roles')
  })

  it('refuses a key spelt with an escape the second time', async () => {
    await corrupt('{"attributes":{"alice":{"suspended":true},"\\u0061lice":{}}}', 'alice')
  })

  it('CONTROL: reads the same key in two different objects', async () => {
    const { adapter } = open(
      `{"roles":{"viewer":${role},"editor":{"id":"editor","name":"Editor","permissions":[]}},"attributes":{"alice":{"id":"a"},"bob":{"id":"b"}}}`,
    )
    expect(await adapter.getSubjectAttributes('alice')).toEqual({ id: 'a' })
    expect((await adapter.listRoles()).map((r) => r.id).sort()).toEqual(['editor', 'viewer'])
  })
})
