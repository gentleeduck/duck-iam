import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode } from '../../../core/errors'
import type { AccessControl } from '../../../core/types'
import { type IamFile, IamFileAdapter } from '../index'

async function rejectsWithCode(
  p: Promise<unknown>,
  code: 'IAM_FILE_MKDIR_FAILED' | 'IAM_FILE_READ_FAILED',
): Promise<boolean> {
  const err = await p.then(
    () => undefined,
    (e: unknown) => e,
  )
  return hasIamErrorCode(err, code)
}

type A = 'read'
type R = 'post'
type Ro = 'viewer' | 'editor'
type S = 'org-1'

const STORE = '/store.json'

function errno(code: string): NodeJS.ErrnoException {
  const err = new Error(code) as NodeJS.ErrnoException
  err.code = code
  return err
}

/** Fake FS whose individual operations can be made to fail with a given errno. */
function makeFS(fail: { write?: string; mkdir?: string; read?: string } = {}, seed?: string): IamFile.IFS {
  const files = new Map<string, string>()
  if (seed !== undefined) files.set(STORE, seed)
  const dirs = new Set<string>()
  return {
    async mkdir(path: string) {
      if (fail.mkdir) throw errno(fail.mkdir)
      if (dirs.has(path)) throw errno('EEXIST')
      dirs.add(path)
    },
    async readFile(path: string) {
      if (fail.read) throw errno(fail.read)
      const v = files.get(path)
      if (v == null) throw errno('ENOENT')
      return v
    },
    async writeFile(path: string, data: string) {
      if (fail.write) throw errno(fail.write)
      files.set(path, data)
    },
  }
}

const policy: AccessControl.IPolicy<A, R, Ro> = {
  algorithm: 'deny-overrides',
  id: 'p1',
  name: 'Allow Read',
  rules: [{ actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r1', priority: 10, resources: ['post'] }],
}

describe('IamFileAdapter I/O failure handling', () => {
  let warnSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
  })
  afterEach(() => {
    warnSpy.mockRestore()
  })

  it('surfaces a writeFile failure from every mutating method', async () => {
    // Seeded with `viewer` since `assignRole` refuses an unstored role; `editor` never lands, as its `saveRole` fails.
    const seed = JSON.stringify({
      assignments: {},
      attributes: {},
      policies: {},
      roles: { viewer: { id: 'viewer', name: 'Viewer', permissions: [] } },
    })
    const adapter = new IamFileAdapter<A, R, Ro, S>({ fs: makeFS({ write: 'EACCES' }, seed), path: STORE })
    await expect(adapter.savePolicy(policy)).rejects.toThrow(/EACCES/)
    await expect(adapter.deletePolicy('p1')).rejects.toThrow(/EACCES/)
    await expect(adapter.saveRole({ id: 'editor', name: 'Editor', permissions: [] })).rejects.toThrow(/EACCES/)
    await expect(adapter.deleteRole('editor')).rejects.toThrow(/EACCES/)
    await expect(adapter.assignRole('user-1', 'viewer')).rejects.toThrow(/EACCES/)
    await expect(adapter.setSubjectAttributes('user-1', { team: 'A' })).rejects.toThrow(/EACCES/)
  })

  it('reports a non-EEXIST mkdir failure with the explicit parent-directory message', async () => {
    const adapter = new IamFileAdapter<A, R, Ro, S>({ fs: makeFS({ mkdir: 'EPERM' }), path: '/nested/store.json' })
    expect(await rejectsWithCode(adapter.savePolicy(policy), 'IAM_FILE_MKDIR_FAILED')).toBe(true)
  })

  it('an unreadable store fails the read rather than presenting an empty (deny-everything) store', async () => {
    const adapter = new IamFileAdapter<A, R, Ro, S>({ fs: makeFS({ read: 'EACCES' }), path: STORE })
    expect(await rejectsWithCode(adapter.listPolicies(), 'IAM_FILE_READ_FAILED')).toBe(true)
    expect(await rejectsWithCode(adapter.getSubjectRoles('user-1'), 'IAM_FILE_READ_FAILED')).toBe(true)
    expect(await rejectsWithCode(adapter.getSubjectAttributes('user-1'), 'IAM_FILE_READ_FAILED')).toBe(true)
  })

  it('a failed load is not cached - a later successful read still works', async () => {
    let failing = true
    const files = new Map<string, string>([[STORE, JSON.stringify({ policies: { p1: policy } })]])
    const fs: IamFile.IFS = {
      async mkdir() {},
      async readFile(path: string) {
        if (failing) throw errno('EIO')
        const v = files.get(path)
        if (v == null) throw errno('ENOENT')
        return v
      },
      async writeFile() {},
    }
    const adapter = new IamFileAdapter<A, R, Ro, S>({ fs, path: STORE })
    expect(await rejectsWithCode(adapter.listPolicies(), 'IAM_FILE_READ_FAILED')).toBe(true)
    failing = false
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['p1'])
  })

  it('concurrent first reads share one readFile (in-flight dedupe)', async () => {
    let reads = 0
    const fs: IamFile.IFS = {
      async mkdir() {},
      async readFile() {
        reads++
        await new Promise((r) => setTimeout(r, 5))
        return JSON.stringify({ policies: { p1: policy } })
      },
      async writeFile() {},
    }
    const adapter = new IamFileAdapter<A, R, Ro, S>({ fs, path: STORE })
    const [a, b] = await Promise.all([adapter.listPolicies(), adapter.listPolicies()])
    expect(a.map((p) => p.id)).toEqual(['p1'])
    expect(b.map((p) => p.id)).toEqual(['p1'])
    expect(reads).toBe(1)
  })
})

// A store replaced by removing it and copying the new one in was gone for a moment, and read in that gap as an empty
// store: a policy-list refresh then cached "no policies" beside cached roles, and a suspended user was let in.
describe('IamFileAdapter store that is gone after it was read', () => {
  const seed = JSON.stringify({ policies: { p1: policy }, roles: {} })
  /** A disk whose driver reports stamps, so each call looks at the file. */
  const disk = () => {
    const files = new Map<string, { data: string; mtimeMs: number }>()
    let clock = 1
    const missing = (): never => {
      throw errno('ENOENT')
    }
    const fs: IamFile.IFS = {
      async mkdir() {
        throw errno('EEXIST')
      },
      async readFile(path: string) {
        return (files.get(path) ?? missing()).data
      },
      async stat(path: string) {
        const file = files.get(path) ?? missing()
        return { ino: 1, mode: 0o600, mtimeMs: file.mtimeMs, size: file.data.length }
      },
      async writeFile(path: string, data: string) {
        files.set(path, { data, mtimeMs: clock++ })
      },
    }
    return { files, fs, put: (data: string) => files.set(STORE, { data, mtimeMs: clock++ }) }
  }

  it('refuses to read it as empty, says ENOENT, and reads it again once it is back', async () => {
    const d = disk()
    d.put(seed)
    const adapter = new IamFileAdapter<A, R, Ro, S>({ fs: d.fs, path: STORE })
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['p1'])
    d.files.delete(STORE)
    const err = await adapter.listPolicies().then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_FILE_READ_FAILED') && err.meta.code).toBe('ENOENT')
    // Another adapter over the same file in this realm refuses it too, and nothing is written in the gap.
    const other = new IamFileAdapter<A, R, Ro, S>({ fs: d.fs, path: STORE })
    expect(await rejectsWithCode(other.listRoles(), 'IAM_FILE_READ_FAILED')).toBe(true)
    expect(await rejectsWithCode(other.savePolicy({ ...policy, id: 'p2' }), 'IAM_FILE_READ_FAILED')).toBe(true)
    expect(d.files.has(STORE)).toBe(false)
    d.put(seed)
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['p1'])
  })

  it('refuses it once this realm wrote it, too', async () => {
    const d = disk()
    const adapter = new IamFileAdapter<A, R, Ro, S>({ fs: d.fs, path: STORE })
    await adapter.savePolicy(policy)
    d.files.delete(STORE)
    expect(await rejectsWithCode(adapter.listPolicies(), 'IAM_FILE_READ_FAILED')).toBe(true)
  })

  it('CONTROL: still reads a file this realm never saw as an empty store, and creates it', async () => {
    const d = disk()
    const adapter = new IamFileAdapter<A, R, Ro, S>({ fs: d.fs, path: STORE })
    expect(await adapter.listPolicies()).toEqual([])
    await adapter.savePolicy(policy)
    expect(d.files.has(STORE)).toBe(true)
  })
})
