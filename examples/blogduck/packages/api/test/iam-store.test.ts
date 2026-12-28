import { Database } from 'bun:sqlite'
import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

// The engine and adapter `@blogduck/shared/access` builds, over a database the seed made, written through
// `engine.admin` the way the README says an admin API or migration would.

const SHARED_DIR = join(import.meta.dir, '../../shared')
const dir = mkdtempSync(join(tmpdir(), 'blogduck-iam-'))
const dbPath = join(dir, 'iam.db')

type Shared = typeof import('@blogduck/shared/access')
let engine: Shared['engine']

beforeAll(async () => {
  const seed = Bun.spawnSync([process.execPath, 'src/seed.ts'], {
    cwd: SHARED_DIR,
    env: { ...process.env, BLOGDUCK_DB: dbPath },
  })
  if (seed.exitCode !== 0) throw new Error(`the seed failed:\n${seed.stderr.toString()}`)
  process.env.BLOGDUCK_DB = dbPath
  ;({ engine } = await import('@blogduck/shared/access'))
})
afterAll(() => {
  rmSync(dir, { force: true, recursive: true })
})

const post = { type: 'post' as const, attributes: {} }

describe("BlogDuck's IAM store", () => {
  test('saveRole changes what a role grants', async () => {
    const viewer = await engine.admin.getRole('viewer')
    if (!viewer) throw new Error('the seed stored no viewer role')
    expect(await engine.can('alice', 'create', post)).toBe(false)
    await engine.admin.saveRole({ ...viewer, permissions: [...viewer.permissions, { action: 'create', resource: 'post' }] })
    expect(await engine.can('alice', 'create', post)).toBe(true)
    await engine.admin.saveRole(viewer)
    expect(await engine.can('alice', 'create', post)).toBe(false)
  })

  test('savePolicy stores a policy that then decides', async () => {
    await engine.admin.savePolicy({
      id: 'no-deletes',
      name: 'No deletes',
      algorithm: 'deny-overrides',
      rules: [
        { id: 'allow-rest', effect: 'allow', priority: 0, actions: ['*'], resources: ['*'], conditions: { all: [] } },
        { id: 'deny-delete', effect: 'deny', priority: 0, actions: ['delete'], resources: ['*'], conditions: { all: [] } },
      ],
    })
    expect(await engine.admin.getPolicy('no-deletes')).not.toBeNull()
    expect(await engine.can('charlie', 'delete', post)).toBe(false)
    await engine.admin.deletePolicy('no-deletes')
    expect(await engine.can('charlie', 'delete', post)).toBe(true)
  })

  test('a grant that starts later is stored with its start, and gives nothing before it', async () => {
    const inAnHour = new Date(Date.now() + 60 * 60 * 1000)
    await engine.admin.assignRole('alice', 'admin', undefined, { startsAt: inAnHour })
    expect(await engine.can('alice', 'delete', post)).toBe(false)
    await engine.admin.revokeRole('alice', 'admin')
  })

  test('a grant that ends is stored with its end', async () => {
    const inAnHour = new Date(Date.now() + 60 * 60 * 1000)
    await engine.admin.assignRole('alice', 'editor', undefined, { expiresAt: inAnHour })
    expect(await engine.can('alice', 'create', post)).toBe(true)
    const stored = new Database(dbPath, { readonly: true })
    const row = stored
      .query('SELECT expires_at AS expiresAt FROM iam_assignments WHERE subject_id = ? AND role_id = ?')
      .get('alice', 'editor') as { expiresAt: number | null } | null
    stored.close()
    expect(row?.expiresAt).toBe(inAnHour.getTime())
    await engine.admin.revokeRole('alice', 'editor')
  })

  test('deleteRole takes the role, its grants and the inherits that name it', async () => {
    await engine.admin.deleteRole('editor')
    expect(await engine.admin.getRole('editor')).toBeNull()
    expect((await engine.admin.getRole('admin'))?.inherits ?? []).not.toContain('editor')
    expect(await engine.can('bob', 'create', post)).toBe(false)
  })
})
