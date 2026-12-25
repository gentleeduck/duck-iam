import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode } from '../../../core/errors'
import { type IamFile, IamFileAdapter } from '../index'

async function rejectsWithPathInvalid(p: Promise<unknown>): Promise<boolean> {
  const err = await p.then(
    () => undefined,
    (e: unknown) => e,
  )
  return hasIamErrorCode(err, 'IAM_FILE_PATH_INVALID')
}

// Pins the containment window: `_assertWithinRoot` runs on cache misses and every write, not on cached reads,
// so a symlink swapped in after the first read is caught by the next write.

type Fs = IamFile.IFS & { realpaths: Map<string, string>; calls: string[] }

function makeFs(initial: Record<string, unknown>): Fs {
  const files = new Map<string, string>([['/root/store.json', JSON.stringify(initial)]])
  const realpaths = new Map<string, string>([
    ['/root', '/root'],
    ['/root/store.json', '/root/store.json'],
  ])
  const calls: string[] = []
  return {
    calls,
    async mkdir() {},
    async readFile(path: string) {
      const v = files.get(path)
      if (v === undefined) {
        const err: NodeJS.ErrnoException = new Error('ENOENT')
        err.code = 'ENOENT'
        throw err
      }
      return v
    },
    async realpath(path: string) {
      calls.push(path)
      const v = realpaths.get(path)
      if (v === undefined) {
        const err: NodeJS.ErrnoException = new Error('ENOENT')
        err.code = 'ENOENT'
        throw err
      }
      return v
    },
    realpaths,
    async writeFile(path: string, data: string) {
      files.set(path, data)
    },
  }
}

let warn: ReturnType<typeof vi.spyOn> | undefined
beforeEach(() => {
  warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
})
afterEach(() => {
  warn?.mockRestore()
})

describe('file adapter containment is checked on a cache miss and on every write', () => {
  it('does not re-run realpath for a read served from cache', async () => {
    const fs = makeFs({ policies: {}, roles: {} })
    const adapter = new IamFileAdapter({ fs, path: '/root/store.json', rootDir: '/root' })
    await adapter.listPolicies()
    const afterFirst = fs.calls.length
    expect(afterFirst).toBeGreaterThan(0)
    await adapter.listPolicies()
    await adapter.listRoles()
    // Cached reads do not re-check.
    expect(fs.calls.length).toBe(afterFirst)
  })

  it('catches a store swapped out from under it at the next write, and fails closed', async () => {
    const fs = makeFs({ policies: {}, roles: {} })
    const adapter = new IamFileAdapter({ fs, path: '/root/store.json', rootDir: '/root' })
    await adapter.listPolicies()

    // The attacker's swap: the store path now resolves outside the root.
    fs.realpaths.set('/root/store.json', '/elsewhere/store.json')

    // A cached read is unaffected; this is the window.
    await expect(adapter.listPolicies()).resolves.toEqual([])

    // The write path checks unconditionally and refuses to follow the link.
    expect(
      await rejectsWithPathInvalid(adapter.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] })),
    ).toBe(true)
  })

  // Control: without the swap the same write succeeds, so the rejection above
  // is the containment check and not an unrelated failure.
  it('control: the same write succeeds when the path still resolves inside the root', async () => {
    const fs = makeFs({ policies: {}, roles: {} })
    const adapter = new IamFileAdapter({ fs, path: '/root/store.json', rootDir: '/root' })
    await adapter.listPolicies()
    await expect(
      adapter.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] }),
    ).resolves.toBeUndefined()
  })
})

/** A driver over folders and files whose `realpath` follows the links in `links`, as a real one follows symlinks. */
function linkedFs(links: Record<string, string>, dirs: string[]) {
  const files = new Map<string, string>()
  const folders = new Set<string>(dirs)
  const made: string[] = []
  const written: string[] = []
  const resolve = (path: string): string => {
    for (const [from, to] of Object.entries(links)) {
      if (path === from) return to
      if (path.startsWith(`${from}/`)) return `${to}${path.slice(from.length)}`
    }
    return path
  }
  const missing = (): never => {
    const err: NodeJS.ErrnoException = new Error('ENOENT')
    err.code = 'ENOENT'
    throw err
  }
  const fs: IamFile.IFS = {
    async mkdir(path: string) {
      made.push(path)
      folders.add(resolve(path))
    },
    async readFile(path: string) {
      return files.get(resolve(path)) ?? missing()
    },
    async realpath(path: string) {
      const real = resolve(path)
      return folders.has(real) || files.has(real) ? real : missing()
    },
    async rename(from: string, to: string) {
      const data = files.get(resolve(from)) ?? missing()
      files.delete(resolve(from))
      files.set(resolve(to), data)
    },
    async writeFile(path: string, data: string) {
      written.push(resolve(path))
      files.set(resolve(path), data)
    },
  }
  return { files, folders, fs, links, made, written }
}

const P1 = { algorithm: 'deny-overrides' as const, id: 'p1', name: 'P', rules: [] }

describe('the first write into a folder that is not there yet stays inside rootDir', () => {
  it('refuses a folder it would create through a link that leaves the root, and creates nothing', async () => {
    const disk = linkedFs({ '/root/link': '/outside' }, ['/root', '/outside'])
    const adapter = new IamFileAdapter({ fs: disk.fs, path: '/root/link/sub/store.json', rootDir: '/root' })

    const err = await adapter.savePolicy(P1).then(
      () => undefined,
      (e: unknown) => e,
    )

    expect(hasIamErrorCode(err, 'IAM_FILE_PATH_INVALID') && Reflect.get(Object(err).meta ?? {}, 'reason')).toBe(
      'symlink-escapes-rootdir',
    )
    expect(disk.made).toEqual([])
    expect(disk.written).toEqual([])
  })

  it('refuses when the folder it just made resolves outside the root, before it writes into it', async () => {
    const disk = linkedFs({}, ['/root'])
    const mkdir = disk.fs.mkdir.bind(disk.fs)
    // Someone swaps the new folder for a link between the check and the write.
    disk.fs.mkdir = async (path: string) => {
      await mkdir(path)
      disk.links['/root/sub'] = '/outside/sub'
      disk.folders.add('/outside/sub')
    }
    const adapter = new IamFileAdapter({ fs: disk.fs, path: '/root/sub/store.json', rootDir: '/root' })

    expect(await rejectsWithPathInvalid(adapter.savePolicy(P1))).toBe(true)
    expect(disk.written).toEqual([])
  })

  it('control: makes the folder and writes when everything stays inside the root', async () => {
    const disk = linkedFs({ '/root/link': '/root/real' }, ['/root', '/root/real'])
    const adapter = new IamFileAdapter({ fs: disk.fs, path: '/root/link/sub/store.json', rootDir: '/root' })

    await adapter.savePolicy(P1)

    expect(disk.made).toEqual(['/root/link/sub'])
    expect([...disk.files.keys()]).toEqual(['/root/real/sub/store.json'])
  })
})

describe('a name that starts with two dots is inside the root', () => {
  it('accepts a store under a folder named "..data" at construction and at the write', async () => {
    const disk = linkedFs({}, ['/root', '/root/..data'])
    const adapter = new IamFileAdapter({ fs: disk.fs, path: '/root/..data/store.json', rootDir: '/root' })

    await adapter.savePolicy(P1)

    expect([...disk.files.keys()]).toEqual(['/root/..data/store.json'])
  })

  it('still refuses a path that leaves the root', () => {
    const disk = linkedFs({}, ['/root'])
    expect(() => new IamFileAdapter({ fs: disk.fs, path: '/rooted/store.json', rootDir: '/root' })).toThrow()
    expect(() => new IamFileAdapter({ fs: disk.fs, path: '/store.json', rootDir: '/root' })).toThrow()
  })
})
