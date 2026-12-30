import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamEngine } from '../../../core/engine'
import { hasIamErrorCode } from '../../../core/errors'
import { type IamFile, IamFileAdapter } from '../index'

// A file store read by more than one adapter. Up to 6.0.0 each adapter read the file once and then answered from its
// own copy until the process ended: a revoke made by another process, or by another adapter over the same file in this
// one (a Next app holds one per bundle), was honored with no time limit, through cacheTTL, an invalidator and
// engine.cache.invalidate(). A write from such a copy then put the revoked grant back on disk. And a write changed
// the copy before it was on disk, so a read in between answered from a write that could still fail.

const PATH = '/data/iam.json'
const ROOT = '/data'

const viewer = { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }
const POST = { attributes: {}, type: 'post' as const }

/** One disk, which several drivers can share, as several processes share one filesystem. */
function makeDisk(store: Record<string, unknown>) {
  const files = new Map<string, { data: string; ino: number; mtimeMs: number }>()
  let ino = 1
  let clock = 1_000
  const put = (path: string, data: string) => files.set(path, { data, ino: ino++, mtimeMs: clock++ })
  put(PATH, JSON.stringify(store))
  const missing = (): never => {
    throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
  }
  /** A driver over this disk; `stamps: false` reports no inode, size or mtime, as many test fakes. */
  const driver = (opts: { stamps?: boolean } = {}): IamFile.IFS & { reads: number } => {
    const fs = {
      async mkdir() {
        throw Object.assign(new Error('EEXIST'), { code: 'EEXIST' })
      },
      reads: 0,
      async readFile(path: string) {
        fs.reads++
        return (files.get(path) ?? missing()).data
      },
      async rename(from: string, to: string) {
        const file = files.get(from) ?? missing()
        files.delete(from)
        files.set(to, file)
      },
      async writeFile(path: string, data: string) {
        put(path, data)
      },
      ...(opts.stamps !== false && {
        async stat(path: string) {
          const file = files.get(path) ?? missing()
          return { ino: file.ino, mode: 0o600, mtimeMs: file.mtimeMs, size: file.data.length }
        },
      }),
    }
    return fs
  }
  const read = () => JSON.parse((files.get(PATH) ?? missing()).data)
  return { driver, files, put, read }
}

const seeded = {
  assignments: { alice: [{ role: 'viewer' }] },
  attributes: {},
  policies: {},
  roles: { viewer },
}

let warn: ReturnType<typeof vi.spyOn>
beforeEach(() => {
  warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
})
afterEach(() => {
  warn.mockRestore()
})

describe('a file store another process writes', () => {
  it('a reader sees the revoke at its next adapter call', async () => {
    const disk = makeDisk(seeded)
    const writer = new IamFileAdapter({ fs: disk.driver(), path: PATH, rootDir: ROOT })
    const reader = new IamFileAdapter({ fs: disk.driver(), path: PATH, rootDir: ROOT })
    expect(await reader.getSubjectRoles('alice')).toEqual(['viewer'])

    await writer.revokeRole('alice', 'viewer')

    expect(await reader.getSubjectRoles('alice')).toEqual([])
  })

  it('a reader engine sees it once its cache entry goes, by engine.cache.invalidate() or cacheTTL', async () => {
    const disk = makeDisk(seeded)
    const writer = new IamEngine({ adapter: new IamFileAdapter({ fs: disk.driver(), path: PATH, rootDir: ROOT }) })
    const reader = new IamEngine({ adapter: new IamFileAdapter({ fs: disk.driver(), path: PATH, rootDir: ROOT }) })
    expect(await reader.can('alice', 'read', POST)).toBe(true)

    await writer.admin.revokeRole('alice', 'viewer')
    reader.cache.invalidate()

    expect(await reader.can('alice', 'read', POST)).toBe(false)
  })

  it('a write from a process that read before the revoke does not put the grant back', async () => {
    const disk = makeDisk(seeded)
    const writer = new IamFileAdapter({ fs: disk.driver(), path: PATH, rootDir: ROOT })
    const stale = new IamFileAdapter({ fs: disk.driver(), path: PATH, rootDir: ROOT })
    expect(await stale.getSubjectRoles('alice')).toEqual(['viewer'])

    await writer.revokeRole('alice', 'viewer')
    await stale.assignRole('bob', 'viewer')

    expect(disk.read().assignments).toEqual({ alice: [], bob: [{ role: 'viewer' }] })
  })

  it.each([
    ['while it makes the folder, before its temp file', 'mkdir', false],
    ['while it writes its temp file, before the rename', 'temp', true],
  ])('a write that another process races %s writes again on top of it', async (_when, at, unlinks) => {
    const disk = makeDisk(seeded)
    const other = new IamFileAdapter({ fs: disk.driver(), path: PATH, rootDir: ROOT })
    const fs = disk.driver()
    if (unlinks) {
      fs.unlink = async (path: string) => void disk.files.delete(path)
    }
    let raced = false
    const race = async () => {
      if (raced) return
      raced = true
      await other.revokeRole('alice', 'viewer')
    }
    const { mkdir, writeFile } = fs
    fs.mkdir = async (path: string) => {
      if (at === 'mkdir') await race()
      return mkdir.call(fs, path)
    }
    fs.writeFile = async (path, data, options) => {
      await writeFile.call(fs, path, data, options)
      if (at === 'temp' && path.endsWith('.tmp')) await race()
    }
    const adapter = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    await adapter.getSubjectRoles('alice')

    await adapter.assignRole('bob', 'viewer')

    expect(raced).toBe(true)
    expect(disk.read().assignments).toEqual({ alice: [], bob: [{ role: 'viewer' }] })
    expect([...disk.files.keys()]).toEqual([PATH])
  })

  it('refuses a write while the file keeps changing under it, and writes nothing', async () => {
    const disk = makeDisk(seeded)
    const fs = disk.driver()
    const unlinked: string[] = []
    fs.unlink = async (path: string) => {
      unlinked.push(path)
      disk.files.delete(path)
    }
    // Someone rewrites the store, unchanged, while every temp file is written.
    const writeFile = fs.writeFile
    fs.writeFile = async (path, data, options) => {
      await writeFile.call(fs, path, data, options)
      if (path.endsWith('.tmp')) disk.put(PATH, JSON.stringify(seeded))
    }
    const adapter = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })

    const err = await adapter.assignRole('bob', 'viewer').then(
      () => undefined,
      (e: unknown) => e,
    )

    expect(hasIamErrorCode(err, 'IAM_FILE_STORE_CHANGED')).toBe(true)
    expect(disk.read().assignments).toEqual(seeded.assignments)
    expect([...disk.files.keys()]).toEqual([PATH])
    expect(unlinked).toHaveLength(5)
  })

  it('re-runs the write on what is on disk, so it refuses a role deleted meanwhile', async () => {
    const disk = makeDisk(seeded)
    const writer = new IamFileAdapter({ fs: disk.driver(), path: PATH, rootDir: ROOT })
    const stale = new IamFileAdapter({ fs: disk.driver(), path: PATH, rootDir: ROOT })
    await stale.listRoles()

    await writer.deleteRole('viewer')
    const err = await stale.assignRole('bob', 'viewer').then(
      () => undefined,
      (e: unknown) => e,
    )

    expect(hasIamErrorCode(err, 'IAM_ROLE_NOT_FOUND')).toBe(true)
    expect(disk.read().roles).toEqual({})
  })

  it('a driver that reports no inode, size or mtime reads once per adapter, as up to 6.0.0', async () => {
    const disk = makeDisk(seeded)
    const fs = disk.driver({ stamps: false })
    const adapter = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    await adapter.getSubjectRoles('alice')
    await adapter.getSubjectRoles('alice')
    expect(fs.reads).toBe(1)
    // A new adapter still reads the file, so a hand edit is picked up by the next one.
    disk.put(PATH, JSON.stringify({ ...seeded, assignments: {} }))
    expect(await new IamFileAdapter({ fs, path: PATH, rootDir: ROOT }).getSubjectRoles('alice')).toEqual([])
  })

  it('reads the file again only when it changed', async () => {
    const disk = makeDisk(seeded)
    const fs = disk.driver()
    const adapter = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    await Promise.all([adapter.getSubjectRoles('alice'), adapter.listRoles(), adapter.listPolicies()])
    await adapter.getSubjectRoles('alice')
    expect(fs.reads).toBe(1)
  })
})

describe('adapters over one file in one process', () => {
  // A driver with no inode or mtime, so only the shared state can make them agree.
  it('share what they read and write', async () => {
    const disk = makeDisk(seeded)
    const fs = disk.driver({ stamps: false })
    const a = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    const b = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    expect(await b.getSubjectRoles('alice')).toEqual(['viewer'])

    await a.revokeRole('alice', 'viewer')

    expect(await b.getSubjectRoles('alice')).toEqual([])
  })

  it('a write through one does not put back a revoke made through the other', async () => {
    const disk = makeDisk(seeded)
    const fs = disk.driver({ stamps: false })
    const a = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    const b = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    await b.getSubjectRoles('alice')

    await a.revokeRole('alice', 'viewer')
    await b.assignRole('bob', 'viewer')

    expect(disk.read().assignments).toEqual({ alice: [], bob: [{ role: 'viewer' }] })
  })

  it('two writes at once, one through each, both land', async () => {
    const disk = makeDisk(seeded)
    const fs = disk.driver({ stamps: false })
    const a = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    const b = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })

    await Promise.all([a.assignRole('bob', 'viewer'), b.assignRole('carol', 'viewer')])

    expect(Object.keys(disk.read().assignments).sort()).toEqual(['alice', 'bob', 'carol'])
  })

  it('share it whether given the module namespace of node:fs/promises or its CommonJS exports', async () => {
    const disk = makeDisk(seeded)
    const exportsObject = disk.driver({ stamps: false })
    const namespace = { ...exportsObject, default: exportsObject }
    const a = new IamFileAdapter({ fs: namespace, path: PATH, rootDir: ROOT })
    const b = new IamFileAdapter({ fs: exportsObject, path: PATH, rootDir: ROOT })
    await b.getSubjectRoles('alice')

    await a.revokeRole('alice', 'viewer')

    expect(await b.getSubjectRoles('alice')).toEqual([])
  })

  it('each checks its own rootDir before it answers from what another read', async () => {
    const disk = makeDisk(seeded)
    const fs = disk.driver()
    fs.realpath = async (path: string) => (path === ROOT ? ROOT : '/elsewhere/iam.json')
    const open = new IamFileAdapter({ fs, path: PATH })
    const rooted = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    expect(await open.getSubjectRoles('alice')).toEqual(['viewer'])

    const err = await rooted.getSubjectRoles('alice').then(
      () => undefined,
      (e: unknown) => e,
    )

    expect(hasIamErrorCode(err, 'IAM_FILE_PATH_INVALID')).toBe(true)
  })
})

describe('a read that was in flight when a write in this process landed', () => {
  it.each([
    ['a driver with no stamp', false],
    ['a driver with a stamp', true],
  ])('is not joined after the write, and its old state is not used, on %s', async (_driver, stamps) => {
    const disk = makeDisk(seeded)
    const fs = disk.driver({ stamps })
    const writer = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    await writer.getSubjectRoles('alice')
    // The next read of the file waits until released.
    const readFile = fs.readFile.bind(fs)
    let release: () => void = () => {}
    const held = new Promise<void>((resolve) => {
      release = resolve
    })
    let armed = true
    fs.readFile = async (path: string, encoding: 'utf8') => {
      const data = await readFile(path, encoding)
      if (armed) {
        armed = false
        await held
      }
      return data
    }
    // A new adapter reads the file, slowly: it read alice's grant before the revoke below.
    const slow = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    if (stamps) disk.put(PATH, JSON.stringify(seeded))
    const lateRead = slow.getSubjectRoles('alice')
    await vi.waitFor(() => expect(armed).toBe(false))
    // With a stamp, another process rewrites the file meanwhile, so the revoke does not wait for the slow read.
    if (stamps) disk.put(PATH, JSON.stringify(seeded))

    // The revoke, and another new adapter's write, issued while the slow read is still in flight.
    const revoke = writer.revokeRole('alice', 'viewer')
    const later = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    const write = later.assignRole('bob', 'viewer')
    await new Promise((resolve) => setTimeout(resolve, 5))
    release()

    // The read began before the revoke, so it may answer from before it; the writes may not.
    expect(await lateRead).toEqual(['viewer'])
    await revoke
    await write
    expect(disk.read().assignments).toEqual({ alice: [], bob: [{ role: 'viewer' }] })
    expect(await slow.getSubjectRoles('alice')).toEqual([])
    expect(await later.getSubjectRoles('alice')).toEqual([])
  })
})

describe('two reads of the file at different stamps', () => {
  it('where the older one finishes first leave the newer state, and a write after them keeps the revoke', async () => {
    const disk = makeDisk(seeded)
    const fs = disk.driver()
    // Each read takes the file as it is when it starts, and waits until released.
    const readFile = fs.readFile.bind(fs)
    const gates: Array<() => void> = []
    let holding = true
    fs.readFile = async (path: string, encoding: 'utf8') => {
      const data = await readFile(path, encoding)
      if (holding) await new Promise<void>((resolve) => gates.push(resolve))
      return data
    }
    const first = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    const second = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    const other = new IamFileAdapter({ fs: disk.driver(), path: PATH, rootDir: ROOT })

    const older = first.getSubjectRoles('alice')
    await vi.waitFor(() => expect(gates).toHaveLength(1))
    await other.revokeRole('alice', 'viewer')
    const newer = second.getSubjectRoles('alice')
    await new Promise((resolve) => setTimeout(resolve, 5))
    gates[0]?.()
    await older
    holding = false
    for (const release of gates) release()

    expect(await newer).toEqual([])
    expect(await first.getSubjectRoles('alice')).toEqual([])
    await first.assignRole('bob', 'viewer')
    expect(disk.read().assignments).toEqual({ alice: [], bob: [{ role: 'viewer' }] })
  })
})

describe('an adapter given no fs driver', () => {
  it.each([
    ['none', undefined],
    ['null', null],
  ])('says so when it is built, given %s', (_given, fs) => {
    // A caller without types can leave the required driver out; the shared registry needs an object to key it by.
    expect(() => new IamFileAdapter({ fs: fs as never, path: PATH, rootDir: ROOT })).toThrow(
      /IamFileAdapter: `fs` is required/,
    )
  })
})

describe('a write, until it is on disk', () => {
  it('leaves reads answering from what is on disk, and changes them once the rename is done', async () => {
    const disk = makeDisk(seeded)
    const fs = disk.driver()
    const rename = fs.rename?.bind(fs)
    let renaming: () => void = () => {}
    const atRename = new Promise<void>((reached) => {
      fs.rename = (from: string, to: string) =>
        new Promise<void>((done) => {
          reached()
          renaming = () => void rename?.(from, to).then(done)
        })
    })
    const adapter = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    await adapter.getSubjectRoles('alice')

    const revoke = adapter.revokeRole('alice', 'viewer')
    await atRename
    expect(await adapter.getSubjectRoles('alice')).toEqual(['viewer'])

    renaming()
    await revoke
    expect(await adapter.getSubjectRoles('alice')).toEqual([])
  })

  it('that fails leaves nothing behind in memory', async () => {
    const disk = makeDisk(seeded)
    const fs = disk.driver({ stamps: false })
    fs.rename = async () => {
      throw new Error('disk full')
    }
    const adapter = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    await adapter.getSubjectRoles('alice')

    await expect(adapter.revokeRole('alice', 'viewer')).rejects.toThrow('disk full')

    expect(await adapter.getSubjectRoles('alice')).toEqual(['viewer'])
  })
})

describe('the real node:fs/promises', () => {
  it('two processes on one file: a revoke reaches the other, and its write keeps it', async () => {
    const nodeFs = await import('node:fs/promises')
    const { tmpdir } = await import('node:os')
    const dir = await nodeFs.mkdtemp(join(tmpdir(), 'duck-iam-file-writers-'))
    try {
      const path = join(dir, 'iam.json')
      await nodeFs.writeFile(path, JSON.stringify(seeded))
      // Two drivers that are not the same object, as two processes have two copies of the module.
      const driver = (): IamFile.IFS => ({
        chmod: nodeFs.chmod,
        mkdir: nodeFs.mkdir,
        readFile: nodeFs.readFile,
        realpath: nodeFs.realpath,
        rename: nodeFs.rename,
        stat: nodeFs.stat,
        unlink: nodeFs.unlink,
        writeFile: nodeFs.writeFile,
      })
      const writer = new IamFileAdapter({ fs: driver(), path, rootDir: dir })
      const reader = new IamFileAdapter({ fs: driver(), path, rootDir: dir })
      expect(await reader.getSubjectRoles('alice')).toEqual(['viewer'])

      await writer.revokeRole('alice', 'viewer')
      expect(await reader.getSubjectRoles('alice')).toEqual([])
      await reader.assignRole('bob', 'viewer')

      const onDisk = JSON.parse(await nodeFs.readFile(path, 'utf8'))
      expect(onDisk.assignments).toEqual({ alice: [], bob: [{ role: 'viewer' }] })
      expect(await nodeFs.readdir(dir)).toEqual(['iam.json'])
    } finally {
      await nodeFs.rm(dir, { force: true, recursive: true })
    }
  })
})

// The registry of shared stores was keyed by the path as written, so two adapters in one process on one file spelled
// two ways (through a link, or in another case on a case-insensitive volume) kept two states and two queues, and one's
// write could put back a grant the other revoked.
describe('one file store spelled two ways in one process', () => {
  /** A disk where `/link` leads to `/data`, with no stamps, so each adapter trusts the state it shares. */
  const linkedDisk = () => {
    const files = new Map<string, string>([['/data/iam.json', JSON.stringify(seeded)]])
    const real = (path: string) => path.replace(/^\/link\//, '/data/')
    const missing = (): never => {
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    }
    const fs: IamFile.IFS = {
      async mkdir() {
        throw Object.assign(new Error('EEXIST'), { code: 'EEXIST' })
      },
      async readFile(path: string) {
        return files.get(real(path)) ?? missing()
      },
      async realpath(path: string) {
        const at = real(path)
        if (at === '/data' || files.has(at)) return at
        return missing()
      },
      async writeFile(path: string, data: string) {
        files.set(real(path), data)
      },
    }
    return fs
  }

  it('shares one state, so a revoke through one spelling holds through the other', async () => {
    const fs = linkedDisk()
    const direct = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    const linked = new IamFileAdapter({ fs, path: '/link/iam.json' })
    expect(await direct.getSubjectRoles('alice')).toEqual(['viewer'])
    expect(await linked.getSubjectRoles('alice')).toEqual(['viewer'])
    await linked.revokeRole('alice', 'viewer')
    expect(await direct.getSubjectRoles('alice')).toEqual([])
    // A write through the first spelling starts from the revoke, so it does not put the grant back.
    await direct.setSubjectAttributes('bob', { tier: 'gold' })
    expect(await linked.getSubjectRoles('alice')).toEqual([])
  })
})

describe('one file store spelled two ways, before and after the file is there', () => {
  /**
   * A disk with stamps where `/link` is a link to the folder `/data`, and, with `foldCase`, names differ in case only
   * as on a case-insensitive volume. `realpath` answers the name as the file has it.
   */
  const disk = (opts: { foldCase?: boolean; stamps?: boolean } = {}) => {
    const files = new Map<string, { data: string; ino: number; mtimeMs: number }>()
    let ino = 1
    let clock = 1
    const key = (path: string) => {
      const real = path === '/link' ? '/data' : path.replace(/^\/link\//, '/data/')
      return opts.foldCase ? real.toLowerCase() : real
    }
    const missing = (): never => {
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    }
    const fs: IamFile.IFS = {
      async mkdir() {
        throw Object.assign(new Error('EEXIST'), { code: 'EEXIST' })
      },
      async readFile(path: string) {
        return (files.get(key(path)) ?? missing()).data
      },
      async realpath(path: string) {
        const at = key(path)
        if (at === '/data' || files.has(at)) return at
        return missing()
      },
      async rename(from: string, to: string) {
        const file = files.get(key(from)) ?? missing()
        files.delete(key(from))
        files.set(key(to), file)
      },
      ...(opts.stamps !== false && {
        async stat(path: string) {
          const file = files.get(key(path)) ?? missing()
          return { ino: file.ino, mode: 0o600, mtimeMs: file.mtimeMs, size: file.data.length }
        },
      }),
      async unlink(path: string) {
        files.delete(key(path))
      },
      async writeFile(path: string, data: string) {
        files.set(key(path), { data, ino: ino++, mtimeMs: clock++ })
      },
    }
    return { files, fs }
  }
  const role = { id: 'viewer', name: 'Viewer', permissions: [] }

  it('two adapters made before the file is there, one through a linked folder, see each other', async () => {
    const { fs } = disk()
    const direct = new IamFileAdapter({ fs, path: PATH })
    const linked = new IamFileAdapter({ fs, path: '/link/iam.json' })
    expect(await linked.getSubjectRoles('alice')).toEqual([])
    await direct.saveRole(role)
    await direct.assignRole('alice', 'viewer')
    expect(await linked.getSubjectRoles('alice')).toEqual(['viewer'])
    await linked.revokeRole('alice', 'viewer')
    expect(await direct.getSubjectRoles('alice')).toEqual([])
  })

  // With no stamps each adapter trusts the state it shares, so two stores for one file never saw each other's writes.
  it('two adapters made before the file is there, in two cases, see each other once it is', async () => {
    const { fs } = disk({ foldCase: true, stamps: false })
    const lower = new IamFileAdapter({ fs, path: PATH })
    const upper = new IamFileAdapter({ fs, path: '/data/IAM.json' })
    expect(await upper.getSubjectRoles('alice')).toEqual([])
    await lower.saveRole(role)
    await lower.assignRole('alice', 'viewer')
    expect(await upper.getSubjectRoles('alice')).toEqual(['viewer'])
    await upper.revokeRole('alice', 'viewer')
    expect(await lower.getSubjectRoles('alice')).toEqual([])
  })

  it('an adapter that moves to the store of the file once it is there refuses it gone', async () => {
    const { files, fs } = disk({ foldCase: true })
    const lower = new IamFileAdapter({ fs, path: PATH })
    const upper = new IamFileAdapter({ fs, path: '/data/IAM.json' })
    expect(await upper.listRoles()).toEqual([])
    await lower.saveRole(role)
    expect((await upper.listRoles()).map((r) => r.id)).toEqual(['viewer'])
    files.delete('/data/iam.json')
    expect(hasIamErrorCode(await upper.listRoles().catch((e: unknown) => e), 'IAM_FILE_READ_FAILED')).toBe(true)
    expect(hasIamErrorCode(await lower.listRoles().catch((e: unknown) => e), 'IAM_FILE_READ_FAILED')).toBe(true)
  })

  // The store that knew the file was there was the one for the path as written; after the move to the file's own
  // path, a file gone read as one that never was, so as an empty store with no denies.
  it('refuses a file gone after a write, through either spelling', async () => {
    const { files, fs } = disk()
    const direct = new IamFileAdapter({ fs, path: PATH })
    const linked = new IamFileAdapter({ fs, path: '/link/iam.json' })
    await direct.saveRole(role)
    expect(await linked.getRole('viewer')).not.toBeNull()
    files.delete('/data/iam.json')
    for (const adapter of [direct, linked]) {
      const err = await adapter.listRoles().then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_FILE_READ_FAILED') && err.meta.code).toBe('ENOENT')
    }
    // A new adapter with the first spelling shares the store that saw the file.
    const later = new IamFileAdapter({ fs, path: PATH })
    expect(hasIamErrorCode(await later.listRoles().catch((e: unknown) => e), 'IAM_FILE_READ_FAILED')).toBe(true)
  })
})
