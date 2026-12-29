/** Signing an operator out has to end what they act in even when an impersonation starts while it runs, and has to
 *  sign them out of their own sessions even when the impersonations cannot be listed. */
import Database from 'better-sqlite3'
import { drizzle } from 'drizzle-orm/better-sqlite3'
import { describe, expect, it } from 'vitest'
import { DrizzleSqliteAdapter } from '~/adapters/drizzle/sqlite'
import { MemoryAdapter } from '~/adapters/memory'
import { orNull } from '~/core/answer'
import { sha256 } from '~/core/crypto'
import type { AuthEngine, Engine } from '~/core/engine'
import type { Sessions } from '~/core/sessions/sessions.types'
import { ALL_TENANTS } from '~/core/tenant'
import { createTest } from '~/test'
import { SQLITE_DDL } from '~/test/sqlite-schema'

type Hooks = {
  /** Runs once, after the store has answered `listActingBy` and before the answer is handed back. */
  afterListActing?: () => Promise<void>
  /** Runs once, before the store writes a row that carries `actingAs`. */
  beforeActingCreate?: () => Promise<void>
  /** Makes `listActingBy` fail, as a store that is down does. */
  listActingFails?: boolean
}

/** The store, with a seam where another request can land. */
function seamed(base: Sessions.Store, hooks: Hooks): Sessions.Store {
  const once = <K extends keyof Hooks>(key: K): Hooks[K] => {
    const hook = hooks[key]
    hooks[key] = undefined
    return hook
  }
  return {
    create: async (s) => {
      if (s.actingAs) await (once('beforeActingCreate') as Hooks['beforeActingCreate'])?.()
      return base.create(s)
    },
    delete: (id) => base.delete(id),
    deleteAllForIdentities: (ids) => base.deleteAllForIdentities(ids),
    deleteAllForIdentity: (id, ctx) => base.deleteAllForIdentity(id, ctx),
    deleteMany: (ids) => base.deleteMany(ids),
    gc: (now) => base.gc(now),
    getByHash: (hash) => base.getByHash(hash),
    listActingBy: async (id, ctx) => {
      if (hooks.listActingFails) throw new Error('the session store is down')
      const rows = (await base.listActingBy?.(id, ctx)) ?? []
      await (once('afterListActing') as Hooks['afterListActing'])?.()
      return rows
    },
    listByIdentity: (id, ctx) => base.listByIdentity(id, ctx),
    update: (id, patch, expected) => base.update(id, patch, expected),
  }
}

/** Identities and sessions in memory, or in a SQLite database, which keeps no revoke mark. */
function storesFor(kind: 'memory' | 'sqlite'): Engine.Cfg['stores'] {
  if (kind === 'memory') return new MemoryAdapter()
  const sqlite = new Database(':memory:')
  sqlite.exec(SQLITE_DDL)
  return new DrizzleSqliteAdapter(drizzle(sqlite))
}

async function world(kind: 'memory' | 'sqlite' = 'memory') {
  const hooks: Hooks = {}
  const base = storesFor(kind)
  const auth: AuthEngine = createTest({
    stores: {
      credentials: base.credentials,
      identities: base.identities,
      sessions: seamed(base.sessions, hooks),
    },
  })
  const operator = await auth.identities.create({ profile: { email: 'sam@x.test', username: 'sam' } })
  const customer = await auth.identities.create({ profile: { email: 'tina@x.test', username: 'tina' } })
  const operatorSession = async (): Promise<string> =>
    (
      await auth.sessions.create({
        aal: 2,
        factors: [{ completedAt: new Date(), method: 'password' }],
        identityId: operator.id,
        kind: 'user',
      })
    ).sid
  return {
    /** What `operatorId` acts in, read past the seam. */
    acting: async () => (await base.sessions.listActingBy?.(operator.id, ALL_TENANTS)) ?? [],
    /** Starts acting as the customer from `realSid`; answers the sid, or the error it was refused with. */
    actAsCustomer: (realSid: string) =>
      auth.flows
        .impersonate({ authorize: async () => true, realSid, reason: 'ticket 4412', targetIdentityId: customer.id })
        .then((out) => out.sid),
    auth,
    base,
    customerId: customer.id,
    hooks,
    operatorId: operator.id,
    operatorSession,
  }
}

type World = Awaited<ReturnType<typeof world>>

const SIGN_OUTS: [string, (w: World) => Promise<unknown>][] = [
  ['revokeAllForIdentity', (w) => w.auth.sessions.revokeAllForIdentity(w.operatorId, ALL_TENANTS)],
  ['revokeAllForIdentities', (w) => w.auth.sessions.revokeAllForIdentities([w.operatorId])],
  ['revokeAllExcept', (w) => w.auth.sessions.revokeAllExcept(w.operatorId, 'a sid that names no session', ALL_TENANTS)],
  [
    'a credential-change rotation',
    (w) =>
      w.auth.sessions.rotateOrCreate({
        aal: 1,
        factors: [],
        identityId: w.operatorId,
        kind: 'user',
        purpose: 'credential-change',
      }),
  ],
]

describe('an impersonation started while its operator is signed out', () => {
  it.each(SIGN_OUTS)('does not outlive %s', async (_how, signOut) => {
    const w = await world()
    const realSid = await w.operatorSession()
    let started: string | null = null
    // Another request, holding the operator's session, starts acting just after the impersonations were listed.
    w.hooks.afterListActing = async () => {
      started = await w.actAsCustomer(realSid).catch(() => null)
    }

    await signOut(w)

    expect(await w.acting()).toEqual([])
    if (started !== null) expect(await orNull(w.base.sessions.getByHash(sha256(started)))).toBeNull()
    expect(await orNull(w.base.sessions.getByHash(sha256(realSid)))).toBeNull()
  })

  it('is refused when the operator session went between the start reading it and the row being written', async () => {
    // SQLite keeps no revoke mark, so only the start's own second look at the operator session can see this.
    const w = await world('sqlite')
    const realSid = await w.operatorSession()
    w.hooks.beforeActingCreate = async () => {
      await w.auth.sessions.revokeAllForIdentity(w.operatorId, ALL_TENANTS)
    }

    await expect(w.actAsCustomer(realSid)).rejects.toMatchObject({ code: 'AUTH_UNAUTHENTICATED' })

    expect(await w.acting()).toEqual([])
    expect(await w.base.sessions.listByIdentity(w.customerId, ALL_TENANTS)).toEqual([])
  })

  it('is refused when the operator session it names is already gone', async () => {
    const w = await world()
    const realSid = await w.operatorSession()
    const real = await w.auth.sessions.getBySid(realSid)
    await w.auth.sessions.revoke(realSid)

    await expect(
      w.auth.sessions.rotateOrCreate({
        aal: 1,
        actingAs: {
          expiresAt: new Date(Date.now() + 60_000),
          realIdentityId: w.operatorId,
          reason: 'x',
          startedAt: new Date(),
        },
        factors: [],
        identityId: w.customerId,
        kind: 'user',
        previousSid: realSid,
        purpose: 'impersonate-start',
        ...(real.tenantId !== null && { tenantId: real.tenantId }),
      }),
    ).rejects.toMatchObject({ code: 'AUTH_UNAUTHENTICATED' })
    expect(await w.acting()).toEqual([])
  })

  it('CONTROL: starts as before when nothing signs the operator out', async () => {
    const w = await world('sqlite')
    const sid = await w.actAsCustomer(await w.operatorSession())

    expect((await w.acting()).map((s) => s.id)).toEqual([sha256(sid)])
  })
})

describe('a store that cannot list what the operator acts in', () => {
  it.each(SIGN_OUTS)('still ends their own sessions on %s, then reports the failure', async (_how, signOut) => {
    const w = await world()
    const realSid = await w.operatorSession()
    w.hooks.listActingFails = true

    await expect(signOut(w)).rejects.toThrow('the session store is down')

    expect(await orNull(w.base.sessions.getByHash(sha256(realSid)))).toBeNull()
  })
})
