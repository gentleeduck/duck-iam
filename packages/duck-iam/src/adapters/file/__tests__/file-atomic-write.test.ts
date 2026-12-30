import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { type IamFile, IamFileAdapter } from '../index'

const ROOT = '/store'
const PATH = '/store/iam.json'

function fakeFs(withRename: boolean) {
  const files = new Map<string, string>()
  const writes: string[] = []
  const fs: IamFile.IFS = {
    async mkdir() {
      return undefined
    },
    async readFile(path) {
      const v = files.get(path)
      if (v === undefined) {
        throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      }
      return v
    },
    async writeFile(path, data) {
      writes.push(path)
      files.set(path, data)
    },
    ...(withRename && {
      async rename(oldPath: string, newPath: string) {
        const v = files.get(oldPath)
        if (v === undefined) throw new Error('ENOENT')
        files.delete(oldPath)
        files.set(newPath, v)
      },
    }),
  }
  return { files, fs, writes }
}

const policy = { algorithm: 'deny-overrides' as const, id: 'p1', name: 'p1', rules: [] }

describe('file adapter writes atomically when the driver supports rename', () => {
  it('writes to a temp path and renames it over the store', async () => {
    const { files, fs, writes } = fakeFs(true)
    const adapter = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    await adapter.savePolicy(policy)

    expect(writes).toHaveLength(1)
    expect(writes[0]).not.toBe(PATH)
    expect(writes[0]).toMatch(/^\/store\/iam\.json\..*\.tmp$/)
    expect([...files.keys()]).toEqual([PATH])
    expect(JSON.parse(files.get(PATH) ?? '{}').policies.p1.id).toBe('p1')
  })

  it('leaves the previous contents intact when the rename never happens', async () => {
    const { files, fs } = fakeFs(true)
    files.set(PATH, JSON.stringify({ policies: { old: { ...policy, id: 'old' } }, roles: {} }))
    const failing: IamFile.IFS = {
      ...fs,
      async rename() {
        throw new Error('crash before rename')
      },
    }
    const adapter = new IamFileAdapter({ fs: failing, path: PATH, rootDir: ROOT })
    await expect(adapter.savePolicy(policy)).rejects.toThrow('crash before rename')
    expect(JSON.parse(files.get(PATH) ?? '{}').policies.old.id).toBe('old')
  })

  it('falls back to an in-place write when the driver has no rename', async () => {
    const { files, fs, writes } = fakeFs(false)
    const adapter = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    await adapter.savePolicy(policy)
    expect(writes).toEqual([PATH])
    expect([...files.keys()]).toEqual([PATH])
  })
})

// The temp file renamed over the store used to get the process umask's default, so a store kept at 0600 was 0644,
// readable by every local user, after the first admin write.
describe('a write keeps the store file mode', () => {
  /**
   * A driver with modes as on POSIX: a new file gets the mode it is created with, less the bits `umask` clears. Every
   * file has the one owner and group, as a store and its temp file do when the process and the store share them.
   */
  function modalFs(umask: number) {
    const files = new Map<string, { data: string; mode: number }>()
    const log: string[] = []
    const name = (path: string) => (path === PATH ? 'store' : 'tmp')
    const enoent = () => Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    const fs: IamFile.IFS = {
      async chmod(path: string, mode: number) {
        const file = files.get(path)
        if (file === undefined) throw enoent()
        file.mode = mode
        log.push(`chmod ${name(path)} ${mode.toString(8)}`)
      },
      async mkdir() {
        return undefined
      },
      async readFile(path) {
        const file = files.get(path)
        if (file === undefined) throw enoent()
        return file.data
      },
      async rename(oldPath: string, newPath: string) {
        const file = files.get(oldPath)
        if (file === undefined) throw enoent()
        files.delete(oldPath)
        files.set(newPath, file)
        log.push('rename')
      },
      async stat(path: string) {
        const file = files.get(path)
        if (file === undefined) throw enoent()
        // A regular file's type bits ride along, as `fs.stat` reports them.
        return { gid: 20, mode: 0o100000 | file.mode, uid: 501 }
      },
      async writeFile(path: string, data: string, options: 'utf8' | { encoding: 'utf8'; mode: number }) {
        const existing = files.get(path)
        const mode = existing?.mode ?? (typeof options === 'object' ? options.mode : 0o666) & ~umask
        files.set(path, { data, mode })
        log.push(`write ${name(path)} ${mode.toString(8)}`)
      },
    }
    return { files, fs, log }
  }

  const modeOf = (files: Map<string, { mode: number }>) => files.get(PATH)?.mode.toString(8)

  it('creates the temp file no wider than the store and sets its mode before the rename', async () => {
    const { files, fs, log } = modalFs(0o077)
    files.set(PATH, { data: JSON.stringify({ policies: {} }), mode: 0o640 })
    const adapter = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    await adapter.savePolicy(policy)
    // The umask clears the group bit at creation, so only the chmod gives the store its 0640 back.
    expect(log).toEqual(['write tmp 600', 'chmod tmp 640', 'rename'])
    expect(modeOf(files)).toBe('640')
  })

  it('keeps a store at 0600 when the umask would make it 0644', async () => {
    const { files, fs } = modalFs(0o022)
    files.set(PATH, { data: JSON.stringify({ policies: {} }), mode: 0o600 })
    const adapter = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    await adapter.savePolicy(policy)
    expect(modeOf(files)).toBe('600')
  })

  it('creates a new store 0600', async () => {
    const { files, fs } = modalFs(0o022)
    const adapter = new IamFileAdapter({ fs, path: PATH, rootDir: ROOT })
    await adapter.savePolicy(policy)
    expect(modeOf(files)).toBe('600')
  })

  it('leaves the group bits off when the driver does not report a group', async () => {
    const { files, fs, log } = modalFs(0o022)
    files.set(PATH, { data: JSON.stringify({ policies: {} }), mode: 0o640 })
    const stat = fs.stat
    if (stat === undefined) throw new Error('modalFs has stat')
    const noGroups: IamFile.IFS = { ...fs, stat: async (path: string) => ({ mode: (await stat(path)).mode }) }
    await new IamFileAdapter({ fs: noGroups, path: PATH, rootDir: ROOT }).savePolicy(policy)
    // Without the store's group the adapter cannot tell whether the temp file got it.
    expect(log).toEqual(['write tmp 600', 'chmod tmp 600', 'rename'])
    expect(modeOf(files)).toBe('600')
  })

  it('creates a new store 0600 when the driver has no rename and writes in place', async () => {
    const { files, fs } = modalFs(0o022)
    const { rename: _rename, ...inPlace } = fs
    const adapter = new IamFileAdapter({ fs: inPlace, path: PATH, rootDir: ROOT })
    await adapter.savePolicy(policy)
    expect(modeOf(files)).toBe('600')
    // A store that is there already keeps its mode, since a write in place does not change it.
    files.set(PATH, { data: JSON.stringify({ policies: {} }), mode: 0o640 })
    await new IamFileAdapter({ fs: inPlace, path: PATH, rootDir: ROOT }).savePolicy(policy)
    expect(modeOf(files)).toBe('640')
  })

  it('still passes plain `utf8` to a driver that has no stat and chmod', async () => {
    const { fs, writes } = fakeFs(true)
    const seen: unknown[] = []
    const adapter = new IamFileAdapter({
      fs: {
        ...fs,
        async writeFile(path: string, data: string, options: unknown) {
          seen.push(options)
          await fs.writeFile(path, data, 'utf8')
        },
      },
      path: PATH,
      rootDir: ROOT,
    })
    await adapter.savePolicy(policy)
    expect(seen).toEqual(['utf8'])
    expect(writes).toHaveLength(1)
  })

  // The same as the audit's probe: the real `node:fs/promises`, a store at 0600, and the usual umask of 022.
  it.skipIf(process.platform === 'win32')('keeps a 0600 store at 0600 on disk', async () => {
    const nodeFs = await import('node:fs/promises')
    const dir = await nodeFs.mkdtemp(join(tmpdir(), 'duck-iam-file-mode-'))
    const before = process.umask(0o022)
    try {
      const path = join(dir, 'iam.json')
      await nodeFs.writeFile(
        path,
        JSON.stringify({ roles: { admin: { id: 'admin', name: 'Admin', permissions: [] } } }),
      )
      await nodeFs.chmod(path, 0o600)
      const adapter = new IamFileAdapter({ fs: nodeFs, path, rootDir: dir })
      await adapter.assignRole('alice', 'admin')
      expect(((await nodeFs.stat(path)).mode & 0o777).toString(8)).toBe('600')
      expect(await new IamFileAdapter({ fs: nodeFs, path, rootDir: dir }).getSubjectRoles('alice')).toEqual(['admin'])
    } finally {
      process.umask(before)
      await nodeFs.rm(dir, { force: true, recursive: true })
    }
  })
})

// The rename gives the store the temp file's owner and group: the process's, or the folder's group on macOS and BSD and
// under a setgid folder. A store at 0640 in a small group of readers was then readable by every member of another
// group, as wide as the mode bug was, after the first admin write.
describe('a write keeps the store file group', () => {
  /**
   * A driver with owners and groups as on POSIX, under umask 022. The process runs as `uid` and is in `groups`, and a
   * file it creates gets `newGid`. Only root gives a file to another user; an owner may move one to a group it is in.
   */
  function ownedFs(opts: { uid: number; groups: number[]; newGid: number; chown?: false }) {
    const files = new Map<string, { data: string; gid: number; mode: number; uid: number }>()
    const log: string[] = []
    const name = (path: string) => (path === PATH ? 'store' : 'tmp')
    const enoent = () => Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    const file = (path: string) => {
      const found = files.get(path)
      if (found === undefined) throw enoent()
      return found
    }
    const fs: IamFile.IFS = {
      async chmod(path: string, mode: number) {
        file(path).mode = mode
        log.push(`chmod ${name(path)} ${mode.toString(8)}`)
      },
      ...(opts.chown !== false && {
        async chown(path: string, uid: number, gid: number) {
          const target = file(path)
          const allowed = opts.uid === 0 || (uid === target.uid && target.uid === opts.uid && opts.groups.includes(gid))
          if (!allowed) {
            log.push(`chown ${name(path)} ${uid}:${gid} refused`)
            throw Object.assign(new Error('EPERM'), { code: 'EPERM' })
          }
          target.uid = uid
          target.gid = gid
          log.push(`chown ${name(path)} ${uid}:${gid}`)
        },
      }),
      async mkdir() {
        return undefined
      },
      async readFile(path) {
        return file(path).data
      },
      async rename(oldPath: string, newPath: string) {
        const moved = file(oldPath)
        files.delete(oldPath)
        files.set(newPath, moved)
        log.push('rename')
      },
      async stat(path: string) {
        const { gid, mode, uid } = file(path)
        return { gid, mode: 0o100000 | mode, uid }
      },
      async writeFile(path: string, data: string, options: 'utf8' | { encoding: 'utf8'; mode: number }) {
        const existing = files.get(path)
        if (existing !== undefined) {
          existing.data = data
          return
        }
        const mode = (typeof options === 'object' ? options.mode : 0o666) & ~0o022
        files.set(path, { data, gid: opts.newGid, mode, uid: opts.uid })
        log.push(`write ${name(path)} ${mode.toString(8)}`)
      },
    }
    return { files, fs, log }
  }

  const store = (uid: number, gid: number, mode: number) => ({ data: JSON.stringify({ policies: {} }), gid, mode, uid })
  const ownerOf = (files: Map<string, { gid: number; mode: number; uid: number }>) => {
    const found = files.get(PATH)
    return found && `${found.uid}:${found.gid} ${found.mode.toString(8)}`
  }

  it('moves the temp file into the store group before the rename', async () => {
    const { files, fs, log } = ownedFs({ groups: [20, 80], newGid: 20, uid: 501 })
    files.set(PATH, store(501, 80, 0o640))
    await new IamFileAdapter({ fs, path: PATH, rootDir: ROOT }).savePolicy(policy)
    // Created with the owner's bits alone, so no group reads it before it is in the right one.
    expect(log).toEqual(['write tmp 600', 'chown tmp 501:80', 'chmod tmp 640', 'rename'])
    expect(ownerOf(files)).toBe('501:80 640')
  })

  it('leaves the group bits off when the store group cannot be kept', async () => {
    const { files, fs, log } = ownedFs({ groups: [20], newGid: 20, uid: 501 })
    files.set(PATH, store(501, 80, 0o640))
    await new IamFileAdapter({ fs, path: PATH, rootDir: ROOT }).savePolicy(policy)
    expect(log).toEqual(['write tmp 600', 'chown tmp 501:80 refused', 'chmod tmp 600', 'rename'])
    expect(ownerOf(files)).toBe('501:20 600')
  })

  it('leaves the group bits off when the driver cannot change a group', async () => {
    const { files, fs } = ownedFs({ chown: false, groups: [20, 80], newGid: 20, uid: 501 })
    files.set(PATH, store(501, 80, 0o640))
    await new IamFileAdapter({ fs, path: PATH, rootDir: ROOT }).savePolicy(policy)
    expect(ownerOf(files)).toBe('501:20 600')
  })

  it('keeps the owner and the group of a store another user owns, when run as root', async () => {
    const { files, fs } = ownedFs({ groups: [0], newGid: 0, uid: 0 })
    files.set(PATH, store(501, 80, 0o640))
    await new IamFileAdapter({ fs, path: PATH, rootDir: ROOT }).savePolicy(policy)
    expect(ownerOf(files)).toBe('501:80 640')
  })

  it('keeps the group of a store another user owns, when the process is in that group', async () => {
    const { files, fs, log } = ownedFs({ groups: [20, 80], newGid: 20, uid: 502 })
    files.set(PATH, store(501, 80, 0o660))
    await new IamFileAdapter({ fs, path: PATH, rootDir: ROOT }).savePolicy(policy)
    expect(log).toEqual(['write tmp 600', 'chown tmp 501:80 refused', 'chown tmp 502:80', 'chmod tmp 660', 'rename'])
    expect(ownerOf(files)).toBe('502:80 660')
  })

  it('changes nothing when the temp file already has the store owner and group', async () => {
    const { files, fs, log } = ownedFs({ groups: [20, 80], newGid: 80, uid: 501 })
    files.set(PATH, store(501, 80, 0o640))
    await new IamFileAdapter({ fs, path: PATH, rootDir: ROOT }).savePolicy(policy)
    expect(log).toEqual(['write tmp 600', 'chmod tmp 640', 'rename'])
  })

  // The real `node:fs/promises`: a group of this process that a new file in the folder does not get.
  it.skipIf(process.platform === 'win32')('keeps the group of a store on disk', async (ctx) => {
    const nodeFs = await import('node:fs/promises')
    const dir = await nodeFs.mkdtemp(join(tmpdir(), 'duck-iam-file-group-'))
    try {
      const path = join(dir, 'iam.json')
      await nodeFs.writeFile(
        path,
        JSON.stringify({ roles: { admin: { id: 'admin', name: 'Admin', permissions: [] } } }),
      )
      const created = await nodeFs.stat(path)
      const other = (process.getgroups?.() ?? []).find((gid) => gid !== created.gid)
      if (other === undefined) ctx.skip()
      else {
        await nodeFs.chown(path, created.uid, other)
        await nodeFs.chmod(path, 0o640)
        await new IamFileAdapter({ fs: nodeFs, path, rootDir: dir }).assignRole('alice', 'admin')
        const after = await nodeFs.stat(path)
        expect({ gid: after.gid, mode: (after.mode & 0o777).toString(8) }).toEqual({ gid: other, mode: '640' })
      }
    } finally {
      await nodeFs.rm(dir, { force: true, recursive: true })
    }
  })
})

describe('concurrent flushes are serialised', () => {
  // NOTE: file bytes cannot show this, since `_flushNow` serialises the live `_cache` and concurrent payloads match.
  // These tests observe that each write/rename pair completes before the next begins.
  it('one flush completes its write and rename before the next begins', async () => {
    const { files, fs } = fakeFs(true)
    const log: string[] = []
    const traced: IamFile.IFS = {
      ...fs,
      async rename(oldPath: string, newPath: string) {
        // Hold the first rename open so an unserialised second flush would start writing inside it.
        if (log.filter((e) => e === 'rename').length === 0) await new Promise((r) => setTimeout(r, 20))
        await fs.rename?.(oldPath, newPath)
        log.push('rename')
      },
      async writeFile(path: string, data: string) {
        log.push('write')
        await fs.writeFile(path, data, 'utf8')
      },
    }
    const adapter = new IamFileAdapter({ fs: traced, path: PATH, rootDir: ROOT })

    await Promise.all([adapter.savePolicy({ ...policy, id: 'first' }), adapter.savePolicy({ ...policy, id: 'second' })])

    // Interleaved would be write, write, rename, rename.
    expect(log).toEqual(['write', 'rename', 'write', 'rename'])
    const onDisk = JSON.parse(files.get(PATH) ?? '{}')
    expect(Object.keys(onDisk.policies).sort()).toEqual(['first', 'second'])
  })

  it('never leaves two temp files unresolved at once', async () => {
    const { files, fs } = fakeFs(true)
    let peakTmp = 0
    const traced: IamFile.IFS = {
      ...fs,
      async rename(oldPath: string, newPath: string) {
        await new Promise((r) => setTimeout(r, 5))
        await fs.rename?.(oldPath, newPath)
      },
      async writeFile(path: string, data: string) {
        await fs.writeFile(path, data, 'utf8')
        const tmp = [...files.keys()].filter((k) => k.endsWith('.tmp')).length
        if (tmp > peakTmp) peakTmp = tmp
      },
    }
    const adapter = new IamFileAdapter({ fs: traced, path: PATH, rootDir: ROOT })

    await Promise.all([
      adapter.savePolicy({ ...policy, id: 'a' }),
      adapter.savePolicy({ ...policy, id: 'b' }),
      adapter.savePolicy({ ...policy, id: 'c' }),
    ])

    expect(peakTmp).toBe(1)
    expect([...files.keys()]).toEqual([PATH])
  })

  /** A driver whose first `rename` fails and whose later ones work. */
  function flakyOnce(fs: IamFile.IFS): IamFile.IFS {
    let calls = 0
    return {
      ...fs,
      async rename(oldPath: string, newPath: string) {
        calls++
        if (calls === 1) throw new Error('transient')
        await fs.rename?.(oldPath, newPath)
      },
    }
  }

  // Each write builds its own copy, so the queued one must not carry the failed write's change to disk.
  it('a write queued behind a failed one lands without the failed one in it', async () => {
    const { files, fs } = fakeFs(true)
    const adapter = new IamFileAdapter({ fs: flakyOnce(fs), path: PATH, rootDir: ROOT })
    // Issued together, so the second write is queued on the chain behind the failing one.
    const [doomed, queued] = await Promise.allSettled([
      adapter.savePolicy({ ...policy, id: 'doomed' }),
      adapter.savePolicy({ ...policy, id: 'queued' }),
    ])
    expect(doomed.status).toBe('rejected')
    expect(doomed.status === 'rejected' && String(doomed.reason)).toContain('transient')
    // Up to 6.0.0 both shared one changed state, so the queued write was refused with IAM_FILE_STATE_DISCARDED.
    expect(queued.status).toBe('fulfilled')
    expect(Object.keys(JSON.parse(files.get(PATH) ?? '{}').policies)).toEqual(['queued'])
    expect(await adapter.getPolicy('doomed')).toBeNull()
  })

  it('a write issued after a failure succeeds, and the refused write is not in it', async () => {
    const { files, fs } = fakeFs(true)
    files.set(
      PATH,
      JSON.stringify({ assignments: {}, attributes: {}, policies: { old: { ...policy, id: 'old' } }, roles: {} }),
    )
    const adapter = new IamFileAdapter({ fs: flakyOnce(fs), path: PATH, rootDir: ROOT })

    await expect(adapter.savePolicy({ ...policy, id: 'doomed' })).rejects.toThrow('transient')
    // Sequential, so the cache has been discarded and this call reloads the file.
    await adapter.savePolicy({ ...policy, id: 'later' })

    const onDisk = JSON.parse(files.get(PATH) ?? '{}').policies
    expect(Object.keys(onDisk).sort()).toEqual(['later', 'old'])
    // A refused write must leave no trace in memory either.
    expect(await adapter.getPolicy('doomed')).toBeNull()
    expect((await adapter.getPolicy('later'))?.id).toBe('later')
  })
})

// A deploy that links the store into each release (Capistrano linked_files, Deployer shared_files) had the link
// replaced by a regular file at the first write, since the rename lands on the link. The next deploy linked the
// shared file back, and every grant revoked since was back.
describe('a store path that is a link to the store file', () => {
  it.skipIf(process.platform === 'win32')('writes through the link, and keeps it a link', async () => {
    const nodeFs = await import('node:fs/promises')
    const dir = await nodeFs.realpath(await nodeFs.mkdtemp(join(tmpdir(), 'duck-iam-file-link-')))
    try {
      await nodeFs.mkdir(join(dir, 'shared'))
      await nodeFs.mkdir(join(dir, 'release'))
      const shared = join(dir, 'shared', 'iam.json')
      await nodeFs.writeFile(
        shared,
        JSON.stringify({
          assignments: { alice: [{ role: 'admin' }] },
          roles: { admin: { id: 'admin', name: 'Admin', permissions: [] } },
        }),
      )
      const link = join(dir, 'release', 'iam.json')
      await nodeFs.symlink(join('..', 'shared', 'iam.json'), link)
      const adapter = new IamFileAdapter({ fs: nodeFs, path: link, rootDir: dir })
      await adapter.revokeRole('alice', 'admin')
      expect((await nodeFs.lstat(link)).isSymbolicLink()).toBe(true)
      expect(JSON.parse(await nodeFs.readFile(shared, 'utf8')).assignments.alice).toEqual([])
      // Nothing is left beside the link or the file.
      expect(await nodeFs.readdir(join(dir, 'release'))).toEqual(['iam.json'])
      expect(await nodeFs.readdir(join(dir, 'shared'))).toEqual(['iam.json'])
    } finally {
      await nodeFs.rm(dir, { force: true, recursive: true })
    }
  })

  it.skipIf(process.platform === 'win32')('CONTROL: refuses a link to a store outside rootDir', async () => {
    const nodeFs = await import('node:fs/promises')
    const dir = await nodeFs.realpath(await nodeFs.mkdtemp(join(tmpdir(), 'duck-iam-file-link-')))
    try {
      await nodeFs.mkdir(join(dir, 'root'))
      const outside = join(dir, 'outside.json')
      await nodeFs.writeFile(outside, JSON.stringify({ roles: {} }))
      const link = join(dir, 'root', 'iam.json')
      await nodeFs.symlink(outside, link)
      const adapter = new IamFileAdapter({ fs: nodeFs, path: link, rootDir: join(dir, 'root') })
      await expect(adapter.saveRole({ id: 'r', name: 'R', permissions: [] })).rejects.toThrow('IAM_FILE_PATH_INVALID')
      expect(JSON.parse(await nodeFs.readFile(outside, 'utf8'))).toEqual({ roles: {} })
    } finally {
      await nodeFs.rm(dir, { force: true, recursive: true })
    }
  })
})
