import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

// Starts the API the way `bun src/main.ts` does, on a database of its own, and talks to it over HTTP.

const API_DIR = join(import.meta.dir, '..')
const SHARED_DIR = join(API_DIR, '../shared')
/** 0 lets the system pick a free port; set TEST_PORT to pin the first one. */
const BASE_PORT = Number(process.env.TEST_PORT ?? 0)
let started = 0

interface IApi {
  readonly url: string
  /** The address main.ts asked to listen on; `null` when it named none. */
  readonly askedHost: string | null
  stop(): Promise<void>
}

async function startApi(env: Record<string, string> = {}): Promise<IApi> {
  const dir = mkdtempSync(join(tmpdir(), 'blogduck-api-'))
  const report = join(dir, 'listen.json')
  const base = { ...process.env, BLOGDUCK_DB: join(dir, 'test.db') }

  const seed = Bun.spawnSync([process.execPath, 'src/seed.ts'], { cwd: SHARED_DIR, env: base })
  if (seed.exitCode !== 0) throw new Error(`the seed failed:\n${seed.stderr.toString()}`)

  const port = BASE_PORT === 0 ? 0 : BASE_PORT + started++
  const child = Bun.spawn([process.execPath, '--preload', './test/listen-loopback.ts', 'src/main.ts'], {
    cwd: API_DIR,
    env: { ...base, PORT: String(port), LISTEN_REPORT: report, ...env },
    stdout: 'ignore',
    stderr: 'pipe',
  })
  // Read as it comes, so a chatty API never fills the pipe and stalls.
  const stderr = new Response(child.stderr).text()
  const stop = async () => {
    child.kill()
    await child.exited
    rmSync(dir, { force: true, recursive: true })
  }

  const deadline = Date.now() + 15_000
  while (!existsSync(report)) {
    if (child.exitCode !== null || Date.now() > deadline) {
      await stop()
      throw new Error(`the API did not start:\n${await stderr}`)
    }
    await Bun.sleep(50)
  }
  const listened: { askedHost: string | null; port: number } = JSON.parse(readFileSync(report, 'utf8'))
  return { askedHost: listened.askedHost, stop, url: `http://127.0.0.1:${listened.port}` }
}

describe('the API, started as main.ts starts it', () => {
  let api: IApi

  beforeAll(async () => {
    api = await startApi()
  })
  afterAll(async () => {
    await api?.stop()
  })

  test('starts and serves the seeded posts', async () => {
    const res = await fetch(`${api.url}/posts`)
    expect(res.status).toBe(200)
    const posts = (await res.json()) as { title: string }[]
    expect(posts.map((p) => p.title)).toEqual(['Hello World', 'Getting Started with duck-iam', 'Admin Announcement'])
  })
})
