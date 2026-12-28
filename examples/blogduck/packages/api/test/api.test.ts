import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from 'bun:test'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { signSession } from '@blogduck/shared/session'

// Starts the API the way `bun src/main.ts` does, on a database of its own, and talks to it over HTTP.

const API_DIR = join(import.meta.dir, '..')
const SHARED_DIR = join(API_DIR, '../shared')
/** 0 lets the system pick a free port; set TEST_PORT to pin the first one. */
const BASE_PORT = Number(process.env.TEST_PORT ?? 0)
let started = 0

const SECRET = 'the key these tests sign their sessions with'
const WEB_ORIGIN = 'http://localhost:3003'

interface IApi {
  readonly url: string
  /** The database file the seed made and the API reads. */
  readonly dbPath: string
  /** The address main.ts asked to listen on; `null` when it named none. */
  readonly askedHost: string | null
  /** What the seed and then the API wrote to stderr, whole once `stop()` has returned. */
  readonly stderr: Promise<string>
  stop(): Promise<void>
}

async function startApi(env: Record<string, string> = {}): Promise<IApi> {
  const dir = mkdtempSync(join(tmpdir(), 'blogduck-api-'))
  const report = join(dir, 'listen.json')
  // The defaults are under test, so a value from the shell running the tests must not reach the API.
  const inherited = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => name !== 'API_HOST' && name !== 'WEB_ORIGIN'),
  )
  const dbPath = join(dir, 'test.db')
  const base = { ...inherited, BLOGDUCK_DB: dbPath }

  const seed = Bun.spawnSync([process.execPath, 'src/seed.ts'], { cwd: SHARED_DIR, env: base })
  if (seed.exitCode !== 0) throw new Error(`the seed failed:\n${seed.stderr.toString()}`)

  const port = BASE_PORT === 0 ? 0 : BASE_PORT + started++
  const child = Bun.spawn([process.execPath, '--preload', './test/listen-loopback.ts', 'src/main.ts'], {
    cwd: API_DIR,
    env: { ...base, BLOGDUCK_SESSION_SECRET: SECRET, LISTEN_REPORT: report, PORT: String(port), ...env },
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
  const seedStderr = seed.stderr.toString()
  return {
    askedHost: listened.askedHost,
    dbPath,
    stderr: stderr.then((apiStderr) => seedStderr + apiStderr),
    stop,
    url: `http://127.0.0.1:${listened.port}`,
  }
}

/** `Authorization` with a session signed as the web app signs one. */
function sessionOf(userId: string, secret = SECRET, now = Date.now()): Record<string, string> {
  return { authorization: `Bearer ${signSession(userId, secret, now)}` }
}

async function postIds(api: IApi): Promise<number[]> {
  const posts = (await (await fetch(`${api.url}/posts`)).json()) as { id: number }[]
  return posts.map((p) => p.id)
}

/** A browser's preflight for `DELETE /posts/2` with a session, sent from `origin`. */
function preflight(api: IApi, origin: string): Promise<Response> {
  return fetch(`${api.url}/posts/2`, {
    headers: { 'access-control-request-headers': 'authorization', 'access-control-request-method': 'DELETE', origin },
    method: 'OPTIONS',
  })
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

  test('asks to listen on 127.0.0.1', () => {
    expect(api.askedHost).toBe('127.0.0.1')
  })

  describe("answers browsers from the web app's origin alone", () => {
    test('a preflight from another site gets no grant', async () => {
      const res = await preflight(api, 'https://evil.example')
      expect(res.headers.get('access-control-allow-origin')).toBeNull()
      const read = await fetch(`${api.url}/posts`, { headers: { origin: 'https://evil.example' } })
      expect(read.headers.get('access-control-allow-origin')).toBeNull()
    })

    test('the web app may send its session', async () => {
      const res = await preflight(api, WEB_ORIGIN)
      expect(res.headers.get('access-control-allow-origin')).toBe(WEB_ORIGIN)
      expect(res.headers.get('access-control-allow-headers')?.toLowerCase()).toContain('authorization')
    })
  })
})

// Each test here starts an API and a database of its own, so a post one test deletes by mistake cannot fail the next
// test in its place.
describe('the API takes the user from the session', () => {
  let api: IApi

  beforeEach(async () => {
    api = await startApi()
  })
  afterEach(async () => {
    await api?.stop()
  })

  test('one it signed: the admin may delete a post, the viewer may not', async () => {
    const asCharlie = await fetch(`${api.url}/posts/3`, { headers: sessionOf('charlie'), method: 'DELETE' })
    expect(asCharlie.status).toBe(200)
    const asAlice = await fetch(`${api.url}/posts/2`, { headers: sessionOf('alice'), method: 'DELETE' })
    expect(asAlice.status).toBe(403)
  })

  test('never from the x-user-id header', async () => {
    const header = { 'x-user-id': 'charlie' }
    expect((await fetch(`${api.url}/posts/1`, { headers: header, method: 'DELETE' })).status).toBe(401)
    expect((await fetch(`${api.url}/permissions`, { headers: header })).status).toBe(401)
    // Next to a session it changes nothing either.
    const both = { ...sessionOf('alice'), ...header }
    expect((await fetch(`${api.url}/posts/1`, { headers: both, method: 'DELETE' })).status).toBe(403)
    expect(await postIds(api)).toContain(1)
  })

  // This one guards the check of the session itself. An API that ignored Authorization, as 6.0.0's did, passes it too.
  test('nor from a session signed with another key, altered, expired or malformed', async () => {
    const [charliePayload] = signSession('charlie', SECRET).split('.')
    const [, aliceSignature] = signSession('alice', SECRET).split('.')
    const refused = [
      sessionOf('charlie', 'another key, just as long as the real one'),
      { authorization: `Bearer ${charliePayload}.${aliceSignature}` },
      sessionOf('charlie', SECRET, Date.now() - 9 * 60 * 60 * 1000),
      { authorization: 'Bearer not-a-session' },
      { authorization: `Basic ${btoa('charlie:')}` },
    ]
    for (const headers of refused) {
      const res = await fetch(`${api.url}/posts/1`, { headers, method: 'DELETE' })
      expect({ headers, status: res.status }).toEqual({ headers, status: 401 })
    }
    expect(await postIds(api)).toContain(1)
  })

  test("writes the session's user as the author of a new post", async () => {
    const res = await fetch(`${api.url}/posts`, {
      body: JSON.stringify({ authorId: 'charlie', body: 'Signed in as Bob.', id: 99, title: 'From Bob' }),
      headers: { ...sessionOf('bob'), 'content-type': 'application/json', 'x-user-id': 'charlie' },
      method: 'POST',
    })
    expect(res.status).toBe(201)
    // The id is the database's, the next one after the three seeded posts.
    expect(await res.json()).toMatchObject({ authorId: 'bob', id: 4 })
  })

  test('keeps the author and the id when a post is edited', async () => {
    const asBob = { ...sessionOf('bob'), 'content-type': 'application/json' }
    const res = await fetch(`${api.url}/posts/1`, {
      body: JSON.stringify({ authorId: 'charlie', id: 7, title: 'Edited by Bob' }),
      headers: asBob,
      method: 'PUT',
    })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({
      authorId: 'alice',
      body: 'This is the first post.',
      id: 1,
      title: 'Edited by Bob',
    })

    // An edit with nothing a client may change is refused, and changes nothing.
    const authorOnly = await fetch(`${api.url}/posts/1`, {
      body: JSON.stringify({ authorId: 'charlie' }),
      headers: asBob,
      method: 'PUT',
    })
    expect(authorOnly.status).toBe(400)
    const posts = (await (await fetch(`${api.url}/posts`)).json()) as { authorId: string; id: number }[]
    expect(posts.find((p) => p.id === 1)?.authorId).toBe('alice')
  })

  test("serves the session user's permission map", async () => {
    const res = await fetch(`${api.url}/permissions`, { headers: sessionOf('bob') })
    expect(res.status).toBe(200)
    expect(await res.json()).toMatchObject({ 'create:post': true, 'delete:post': false })
  })
})

describe('the API with API_HOST and WEB_ORIGIN set', () => {
  let api: IApi

  beforeAll(async () => {
    api = await startApi({ API_HOST: '::1', WEB_ORIGIN: 'http://127.0.0.1:4000' })
  })
  afterAll(async () => {
    await api?.stop()
  })

  test('asks to listen where API_HOST says', () => {
    expect(api.askedHost).toBe('::1')
  })

  test('allows the origin WEB_ORIGIN names instead of the default one', async () => {
    const named = await preflight(api, 'http://127.0.0.1:4000')
    expect(named.headers.get('access-control-allow-origin')).toBe('http://127.0.0.1:4000')
    const fallback = await preflight(api, WEB_ORIGIN)
    expect(fallback.headers.get('access-control-allow-origin')).toBeNull()
  })
})

// The README's ways to take a role away, a migration, an admin script or another server, all write from a process of
// their own, whose engine is not the API's.
test('honours a revoke made by another process on the next request', async () => {
  const api = await startApi()
  try {
    const asCharlie = sessionOf('charlie')
    expect(await (await fetch(`${api.url}/permissions`, { headers: asCharlie })).json()).toMatchObject({
      'delete:post': true,
    })
    expect((await fetch(`${api.url}/posts/3`, { headers: asCharlie, method: 'DELETE' })).status).toBe(200)

    const revoke = Bun.spawnSync(
      [
        process.execPath,
        '-e',
        "const { engine } = await import('./src/access.ts'); await engine.admin.revokeRole('charlie', 'admin')",
      ],
      { cwd: SHARED_DIR, env: { ...process.env, BLOGDUCK_DB: api.dbPath } },
    )
    expect(revoke.exitCode).toBe(0)

    expect(await (await fetch(`${api.url}/permissions`, { headers: asCharlie })).json()).toMatchObject({
      'delete:post': false,
    })
    expect((await fetch(`${api.url}/posts/2`, { headers: asCharlie, method: 'DELETE' })).status).toBe(403)
    expect(await postIds(api)).toContain(2)
  } finally {
    await api.stop()
  }
})

// The Drizzle adapter warns when it is built if its `ops` lack an operator it uses, so a seed and a start that print
// nothing from it hand it all of them.
test('seeds and starts with no warning from the Drizzle adapter', async () => {
  const api = await startApi()
  await api.stop()
  expect(await api.stderr).not.toContain('[@gentleduck/iam:drizzle]')
})

test('the API refuses to start without BLOGDUCK_SESSION_SECRET', async () => {
  let api: IApi
  try {
    api = await startApi({ BLOGDUCK_SESSION_SECRET: '' })
  } catch (error) {
    expect(String(error)).toContain('BLOGDUCK_SESSION_SECRET must hold at least 32 characters')
    return
  }
  await api.stop()
  throw new Error('the API started without BLOGDUCK_SESSION_SECRET')
})
