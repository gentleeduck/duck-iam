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

/**
 * A driver over folders and files whose `realpath` follows the links in `links`, as a real one follows symlinks. A link
 * whose target is not there is dangling: `realpath` answers ENOENT for it, `lstat` finds it, `mkdir` on it answers
 * EEXIST, and a write through it lands at the target when the target's folder is there.
 */
function linkedFs(links: Record<string, string>, dirs: string[], opts: { lstat?: boolean; rename?: boolean } = {}) {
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
  const exists = (): never => {
    const err: NodeJS.ErrnoException = new Error('EEXIST')
    err.code = 'EEXIST'
    throw err
  }
  /** The entry itself, not followed when it is the last part, as `lstat` and `rename` see it. */
  const entry = (path: string): string => {
    const parent = path.slice(0, path.lastIndexOf('/')) || '/'
    return `${parent === '/' ? '' : resolve(parent)}/${path.slice(path.lastIndexOf('/') + 1)}`
  }
  const fs: IamFile.IFS = {
    async mkdir(path: string) {
      if (Object.hasOwn(links, entry(path)) || folders.has(resolve(path))) exists()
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
    async writeFile(path: string, data: string, options: unknown) {
      if (typeof options === 'object' && Reflect.get(Object(options), 'flag') === 'wx') {
        if (Object.hasOwn(links, entry(path)) || files.has(resolve(path))) exists()
      }
      const real = resolve(path)
      if (!folders.has(real.slice(0, real.lastIndexOf('/')) || '/')) missing()
      written.push(real)
      files.set(real, data)
    },
    ...(opts.rename !== false && {
      async rename(from: string, to: string) {
        const data = files.get(resolve(from)) ?? missing()
        files.delete(resolve(from))
        // A rename replaces a link at `to` with the file, as POSIX rename does.
        delete links[entry(to)]
        files.set(entry(to), data)
      },
    }),
    ...(opts.lstat !== false && {
      async lstat(path: string) {
        const at = entry(path)
        if (Object.hasOwn(links, at)) return { isSymbolicLink: () => true }
        return folders.has(at) || files.has(at) ? { isSymbolicLink: () => false } : missing()
      },
    }),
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

describe('a dangling link on the way to the store', () => {
  /** What a refused write left: the reason, and whatever it made or wrote. */
  async function refused(disk: ReturnType<typeof linkedFs>, path: string) {
    const adapter = new IamFileAdapter({ fs: disk.fs, path, rootDir: '/root' })
    const err = await adapter.savePolicy(P1).then(
      () => undefined,
      (e: unknown) => e,
    )
    return {
      made: disk.made,
      outside: [...disk.files.keys(), ...disk.folders].filter((p) => p.startsWith('/outside/')),
      reason: hasIamErrorCode(err, 'IAM_FILE_PATH_INVALID') && Reflect.get(Object(err).meta ?? {}, 'reason'),
      written: disk.written,
    }
  }

  it('refuses a store that is a link to a file outside the root that is not there yet', async () => {
    const disk = linkedFs({ '/root/store.json': '/outside/store.json' }, ['/root', '/outside'])
    expect(await refused(disk, '/root/store.json')).toEqual({
      made: [],
      outside: [],
      reason: 'dangling-symlink',
      written: [],
    })
  })

  it('refuses a missing folder that is a link to a folder outside the root that is not there yet', async () => {
    const disk = linkedFs({ '/root/sub': '/outside/sub' }, ['/root', '/outside'])
    expect(await refused(disk, '/root/sub/store.json')).toEqual({
      made: [],
      outside: [],
      reason: 'dangling-symlink',
      written: [],
    })
  })

  it('refuses it with a driver that has no lstat and writes in place, by creating the store exclusively', async () => {
    const disk = linkedFs({ '/root/store.json': '/outside/store.json' }, ['/root', '/outside'], {
      lstat: false,
      rename: false,
    })
    expect(await refused(disk, '/root/store.json')).toEqual({
      made: [],
      outside: [],
      reason: 'dangling-symlink',
      written: [],
    })
  })

  it('control: a link to a store inside the root that is there is followed as before', async () => {
    const disk = linkedFs({ '/root/store.json': '/root/real.json' }, ['/root'], { rename: false })
    disk.files.set('/root/real.json', JSON.stringify({ policies: {} }))
    const adapter = new IamFileAdapter({ fs: disk.fs, path: '/root/store.json', rootDir: '/root' })

    await adapter.savePolicy(P1)

    expect(Object.keys(JSON.parse(disk.files.get('/root/real.json') ?? '{}').policies)).toEqual(['p1'])
  })
})

/** A disk with stamps and links, whose `realpath` can be held after it has looked, as a slow one is. */
function linkedDisk(links: Record<string, string>) {
  const files = new Map<string, { data: string; mtimeMs: number }>()
  const realpaths = new Map<string, string>(Object.entries(links))
  let clock = 1
  let held: Promise<void> | undefined
  const missing = (): never => {
    throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
  }
  const driver = (): IamFile.IFS => ({
    async mkdir() {
      throw Object.assign(new Error('EEXIST'), { code: 'EEXIST' })
    },
    async readFile(path: string) {
      return (files.get(realpaths.get(path) ?? path) ?? files.get(path) ?? missing()).data
    },
    async realpath(path: string) {
      const answer = realpaths.get(path) ?? missing()
      if (held !== undefined) await held
      return answer
    },
    async stat(path: string) {
      const file = files.get(realpaths.get(path) ?? path) ?? files.get(path) ?? missing()
      return { ino: 1, mode: 0o600, mtimeMs: file.mtimeMs, size: file.data.length }
    },
    async writeFile(path: string, data: string) {
      files.set(realpaths.get(path) ?? path, { data, mtimeMs: clock++ })
    },
  })
  return {
    driver,
    hold: () => {
      let release = () => {}
      held = new Promise<void>((r) => {
        release = r
      })
      return () => {
        held = undefined
        release()
      }
    },
    put: (path: string, data: unknown) => files.set(path, { data: JSON.stringify(data), mtimeMs: clock++ }),
    realpaths,
  }
}

const viewerRole = { id: 'viewer', name: 'Viewer', permissions: [] }

// A rootDir not there yet, under a linked folder (`/var` to `/private/var` on macOS), was resolved to its own text and
// kept, so the store, resolved through the link, was refused as escaping the root, and stayed so until restart.
describe('a rootDir that is not there yet, under a linked folder', () => {
  it('is resolved through the link, and again once it is there', async () => {
    const d = linkedDisk({ '/var': '/private/var' })
    const fs = d.driver()
    const adapter = new IamFileAdapter({ fs, path: '/var/app/store.json', rootDir: '/var/app' })
    expect(await adapter.listRoles()).toEqual([])
    d.realpaths.set('/var/app', '/private/var/app')
    d.put('/private/var/app/store.json', { roles: {} })
    d.realpaths.set('/var/app/store.json', '/private/var/app/store.json')
    await adapter.saveRole(viewerRole)
    expect((await adapter.listRoles()).map((r) => r.id)).toEqual(['viewer'])
  })

  it('CONTROL: still refuses a store that leaves the root once the root is there', async () => {
    const d = linkedDisk({ '/var': '/private/var', '/var/app': '/private/var/app' })
    d.put('/elsewhere/store.json', { roles: {} })
    d.realpaths.set('/var/app/store.json', '/elsewhere/store.json')
    const adapter = new IamFileAdapter({ fs: d.driver(), path: '/var/app/store.json', rootDir: '/var/app' })
    expect(await rejectsWithPathInvalid(adapter.listRoles())).toBe(true)
  })
})

// The root check of an adapter answering from a state another adapter read was taken as covering whatever was
// published while it ran, so a state read through a link out of the root during the check was answered unchecked.
describe('a state published while the root check runs', () => {
  it('is checked at the next call', async () => {
    const d = linkedDisk({ '/root': '/root', '/root/store.json': '/root/store.json' })
    d.put('/root/store.json', { roles: { viewer: viewerRole } })
    d.put('/outside/store.json', { roles: { admin: { id: 'admin', name: 'Admin', permissions: [] } } })
    const fs = d.driver()
    // No rootDir: it reads what the path leads to, wherever that is.
    const loose = new IamFileAdapter({ fs, path: '/root/store.json' })
    const guarded = new IamFileAdapter({ fs, path: '/root/store.json', rootDir: '/root' })
    await loose.listRoles()
    await guarded.listRoles()
    // A write the guarded adapter has not checked for, so its next call checks again.
    await loose.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
    const release = d.hold()
    const checked = guarded.listRoles()
    await new Promise((r) => setTimeout(r, 5))
    // While the check waits on its realpath, the store becomes a link out of the root, and the other adapter reads it.
    d.realpaths.set('/root/store.json', '/outside/store.json')
    expect((await loose.listRoles()).map((r) => r.id)).toEqual(['admin'])
    release()
    await checked
    expect(await rejectsWithPathInvalid(guarded.listRoles())).toBe(true)
  })
})
