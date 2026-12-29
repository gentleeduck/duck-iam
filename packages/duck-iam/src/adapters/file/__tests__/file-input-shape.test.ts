import { describe, expect, it } from 'vitest'
import { hasIamErrorCode, type IamError, metaOf } from '../../../core/errors'
import type { AccessControl, IamPrimitives } from '../../../core/types'
import { MAX_STORABLE_DEPTH } from '../../../shared/storable'
import { IamFile, IamFileAdapter } from '../index'

function makeFs(): IamFile.IFS {
  const files = new Map<string, string>([['/store.json', '{}']])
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

function makeAdapter() {
  return new IamFileAdapter<string, string, string, string>({ path: '/store.json', fs: makeFs(), rootDir: '/' })
}

describe('IamFileAdapter direct-call input shape', () => {
  it('rejects a string attrs value (the spread-to-chars class)', async () => {
    await expect(
      makeAdapter().setSubjectAttributes('user-1', 'admin=true' as unknown as IamPrimitives.Attributes),
    ).rejects.toThrow('IAM_ATTRIBUTES_INVALID')
  })

  it('rejects an array attrs value', async () => {
    await expect(
      makeAdapter().setSubjectAttributes('user-1', [1, 2] as unknown as IamPrimitives.Attributes),
    ).rejects.toThrow('IAM_ATTRIBUTES_INVALID')
  })

  it('does not corrupt existing attributes on a rejected call', async () => {
    const adapter = makeAdapter()
    await adapter.setSubjectAttributes('user-1', { tier: 'gold' })
    await expect(
      adapter.setSubjectAttributes('user-1', 'attack' as unknown as IamPrimitives.Attributes),
    ).rejects.toThrow()
    expect(await adapter.getSubjectAttributes('user-1')).toEqual({ tier: 'gold' })
  })
})

// The depth was left to the runtime's copy and JSON. On Bun, which go about 40,000 levels deep, a role with metadata
// nested 30,000 deep was saved, and the indented file grew to 1.8 GB.
describe('IamFileAdapter and a row nested past MAX_STORABLE_DEPTH', () => {
  /** `levels` objects, each inside the one before. */
  function nested(levels: number): Record<string, unknown> {
    let value: Record<string, unknown> = {}
    for (let i = 1; i < levels; i++) value = { a: value }
    return value
  }
  /** The issues an `IAM_VALIDATION_FAILED` carries. */
  const issuesOf = (err: unknown) => metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')?.issues
  const roleWith = (metadata: Record<string, unknown>) =>
    ({ id: 'r', metadata, name: 'r', permissions: [{ action: 'read', resource: 'post' }] }) as AccessControl.IRole

  it('refuses a role with metadata nested 30,000 deep, before it copies or writes it', async () => {
    const adapter = makeAdapter()
    const err = await adapter.saveRole(roleWith(nested(30_000))).catch((e: unknown) => e)
    expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
    expect(issuesOf(err)).toEqual([expect.stringMatching(/^LIMIT_EXCEEDED at /)])
    expect(await adapter.listRoles()).toEqual([])
  })

  it('refuses one level past the limit before it writes the file, and keeps a row at it', async () => {
    const fs = makeFs()
    const writes: string[] = []
    const writeFile = fs.writeFile
    fs.writeFile = async (p, d, o) => {
      writes.push(d)
      await writeFile.call(fs, p, d, o)
    }
    const adapter = new IamFileAdapter<string, string, string, string>({ path: '/store.json', fs, rootDir: '/' })
    // The row is the first level and its metadata the second.
    await expect(adapter.saveRole(roleWith(nested(MAX_STORABLE_DEPTH)))).rejects.toThrow('IAM_VALIDATION_FAILED')
    expect(writes).toEqual([])
    await adapter.saveRole(roleWith(nested(MAX_STORABLE_DEPTH - 1)))
    expect(writes).toHaveLength(1)
    expect(await adapter.listRoles()).toHaveLength(1)
  })

  it('refuses a policy nested past it the same way', async () => {
    // The rule list is the second level and the rule the third.
    const policyWith = (metadata: Record<string, unknown>) =>
      ({
        algorithm: 'deny-overrides',
        id: 'p',
        name: 'p',
        rules: [
          {
            actions: ['read'],
            conditions: { all: [] },
            effect: 'allow',
            id: 'r',
            metadata,
            priority: 1,
            resources: ['post'],
          },
        ],
      }) as AccessControl.IPolicy
    const adapter = makeAdapter()
    const err = await adapter.savePolicy(policyWith(nested(MAX_STORABLE_DEPTH - 2))).catch((e: unknown) => e)
    expect(issuesOf(err)).toEqual([expect.stringMatching(/^LIMIT_EXCEEDED at /)])
    await adapter.savePolicy(policyWith(nested(MAX_STORABLE_DEPTH - 3)))
    expect(await adapter.listPolicies()).toHaveLength(1)
  })
})

// An option the adapter does not read was ignored, so a misspelt `rootdir` left the store with no containment root.
describe('IamFileAdapter options', () => {
  it.each([
    ['rootdir', 'rootDir'],
    ['onPolicyErr', 'onPolicyError'],
    ['paht', 'path'],
  ])('refuses the unknown option %s, naming the one it is nearest', (key, nearest) => {
    const init = { [key]: '/', fs: makeFs(), path: '/store.json', rootDir: '/' } as unknown as IamFile.IInit
    expect(() => new IamFileAdapter(init)).toThrow(
      expect.objectContaining({
        code: 'IAM_ENGINE_INVALID_CONFIG',
        meta: expect.objectContaining({ field: key, got: 'unknown option', nearest }),
      }),
    )
  })

  it.each([
    ['null', null],
    ['an array', []],
  ])('refuses options that are %s', (_label, init) => {
    expect(() => new IamFileAdapter(init as unknown as IamFile.IInit)).toThrow(
      expect.objectContaining({ code: 'IAM_ENGINE_INVALID_CONFIG', meta: expect.objectContaining({ field: 'init' }) }),
    )
  })

  it('reads options a class defines, so its rootDir is checked', () => {
    const fs = makeFs()
    class Options {
      readonly fs = fs
      get path(): string {
        return '/srv/iam/store.json'
      }
      get rootDir(): string {
        return '/srv/other'
      }
    }
    expect(() => new IamFileAdapter(new Options() as unknown as IamFile.IInit)).toThrow(
      expect.objectContaining({
        code: 'IAM_FILE_PATH_INVALID',
        meta: expect.objectContaining({ reason: 'escapes-rootdir' }),
      }),
    )
  })
})

// Indented to every depth, a row at the depth limit made each of its lines up to 200 spaces long, so a wide row
// nested near the limit grew the file many times over its own size.
describe('IamFileAdapter indents the store file only to a small depth', () => {
  const writesOf = () => {
    const fs = makeFs()
    const writes: string[] = []
    const writeFile = fs.writeFile
    fs.writeFile = async (p, d, o) => {
      writes.push(d)
      await writeFile.call(fs, p, d, o)
    }
    return {
      adapter: new IamFileAdapter<string, string, string, string>({ fs, path: '/store.json', rootDir: '/' }),
      writes,
    }
  }
  /** A list of `width` lists, each `depth` levels deep, holding one short word. */
  const wideAndDeep = (width: number, depth: number): unknown[] =>
    Array.from({ length: width }, () => {
      let value: unknown = 'x'
      for (let i = 0; i < depth; i++) value = [value]
      return value
    })

  it('keeps a row near the depth limit within a few times its own size', async () => {
    const { adapter, writes } = writesOf()
    const metadata = { deep: wideAndDeep(200, MAX_STORABLE_DEPTH - 4) }
    await adapter.saveRole({ id: 'r', metadata, name: 'r', permissions: [] } as AccessControl.IRole)
    const written = writes.at(-1) ?? ''
    expect(written.length).toBeLessThan(3 * JSON.stringify(metadata).length)
    expect(JSON.parse(written).roles.r.metadata).toEqual(metadata)
  })

  it('CONTROL: writes a store of ordinary depth as JSON.stringify indents it', async () => {
    const { adapter, writes } = writesOf()
    await adapter.saveRole({ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] })
    await adapter.savePolicy({
      algorithm: 'deny-overrides',
      id: 'p',
      name: 'p',
      rules: [
        {
          actions: ['read'],
          conditions: { all: [{ field: 'subject.attributes.tier', operator: 'eq', value: 'gold' }] },
          effect: 'allow',
          id: 'r1',
          priority: 1,
          resources: ['post'],
        },
      ],
    })
    await adapter.setSubjectAttributes('alice', { tags: ['a', 'b'], tier: 'gold' })
    const written = writes.at(-1) ?? ''
    expect(written).toBe(JSON.stringify(JSON.parse(written), null, 2))
  })
})
