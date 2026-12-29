/** An impersonation is the operator's, though its row belongs to the person acted as, so `listByIdentity` of the
 *  operator never finds it. Signing the operator out everywhere, or deleting them, has to end it as it ends every
 *  session of their own, or support keeps acting as a customer after the operator was banned or let go. */
import { describe, expect, it } from 'vitest'
import { MemoryAdapter } from '~/adapters/memory'
import { orNull } from '~/core/answer'
import { sha256 } from '~/core/crypto'
import type { AuthEngine } from '~/core/engine'
import type { Events } from '~/core/events/events.types'
import type { Sessions } from '~/core/sessions/sessions.types'
import { ALL_TENANTS } from '~/core/tenant'
import { JwtTransport } from '~/core/transport/jwt.transport'
import { createTest } from '~/test'

type World = {
  auth: AuthEngine
  adapter: MemoryAdapter
  operatorId: string
  customerId: string
  ended: Events.EventMap['identity.impersonation.ended'][]
  /** A session of the operator's own, in `tenantId` when one is named. */
  operatorSession(tenantId?: string): Promise<string>
  /** Starts acting as the customer from a fresh session of the operator's. */
  actAsCustomer(tenantId?: string): Promise<{ sid: string; session: Sessions.Me; token: string }>
  /** What a request carrying `token` resolves to, or `null` when it carries nobody. */
  resolve(token: string, tenantId?: string): Promise<Sessions.Me | null>
}

async function world(opts: { transport?: JwtTransport; sessions?: (base: Sessions.Store) => Sessions.Store } = {}) {
  const adapter = new MemoryAdapter()
  const auth = createTest({
    adapter,
    ...(opts.transport && { transport: opts.transport }),
    ...(opts.sessions && {
      stores: {
        credentials: adapter.credentials,
        identities: adapter.identities,
        sessions: opts.sessions(adapter.sessions),
      },
    }),
  })
  const operator = await auth.identities.create({ profile: { email: 'sam@x.test', username: 'sam' } })
  const customer = await auth.identities.create({ profile: { email: 'tina@x.test', username: 'tina' } })
  const ended: World['ended'] = []
  auth.events.on('identity.impersonation.ended', (payload) => {
    ended.push(payload)
  })
  const w: World = {
    actAsCustomer: async (tenantId) => {
      const out = await auth.flows.impersonate({
        authorize: async () => true,
        realSid: await w.operatorSession(tenantId),
        reason: 'ticket 4412',
        targetIdentityId: customer.id,
        ...(tenantId !== undefined && { tenantId }),
      })
      const json = out.intents.find((i) => i.type === 'json') as { body: { access_token?: string } } | undefined
      return { session: out.session, sid: out.sid, token: json?.body.access_token ?? out.sid }
    },
    adapter,
    auth,
    customerId: customer.id,
    ended,
    operatorId: operator.id,
    operatorSession: async (tenantId) => {
      const { sid } = await auth.sessions.create({
        aal: 2,
        factors: [{ completedAt: new Date(), method: 'password' }],
        identityId: operator.id,
        kind: 'user',
        ...(tenantId !== undefined && { tenantId }),
      })
      return sid
    },
    resolve: async (token, tenantId) => {
      const headers = new Headers({ authorization: `Bearer ${token}` })
      const resolved = await auth
        .resolveSession({ headers }, tenantId === undefined ? {} : { expectedTenantId: tenantId })
        .orNull()
      return resolved?.session ?? null
    },
  }
  return w
}

describe('signing the operator out everywhere', () => {
  it('ends the impersonations they hold, and answers them with the rest', async () => {
    const w = await world()
    const acting = await w.actAsCustomer()
    expect(await w.resolve(acting.sid)).toMatchObject({ actingAs: { realIdentityId: w.operatorId } })

    const revoked = await w.auth.sessions.revokeAllForIdentity(w.operatorId)

    expect(revoked.map((s) => s.id)).toContain(acting.session.id)
    expect(await w.resolve(acting.sid)).toBeNull()
    expect(await orNull(w.adapter.sessions.getByHash(sha256(acting.sid)))).toBeNull()
    expect(w.ended).toEqual([
      expect.objectContaining({
        endedBy: 'revoke',
        realIdentityId: w.operatorId,
        sessionId: acting.session.id,
        targetIdentityId: w.customerId,
      }),
    ])
  })

  it('is held to the tenant it names, as the sign-out of their own sessions is', async () => {
    const w = await world()
    const acting = await w.actAsCustomer('acme')

    await w.auth.sessions.revokeAllForIdentity(w.operatorId, {})
    expect(await w.resolve(acting.sid, 'acme')).not.toBeNull()

    await w.auth.sessions.revokeAllForIdentity(w.operatorId, { tenantId: 'acme' })
    expect(await w.resolve(acting.sid, 'acme')).toBeNull()
  })

  it('for several identities at once ends their impersonations too', async () => {
    const w = await world()
    const acting = await w.actAsCustomer()

    const revoked = await w.auth.sessions.revokeAllForIdentities([w.operatorId])

    expect(revoked.map((s) => s.id)).toContain(acting.session.id)
    expect(await w.resolve(acting.sid)).toBeNull()
    expect(w.ended).toEqual([expect.objectContaining({ endedBy: 'revoke', sessionId: acting.session.id })])
  })

  it('CONTROL: signing out someone else, or the person acted as in a session of their own, leaves it', async () => {
    const w = await world()
    const acting = await w.actAsCustomer()
    const other = await w.auth.identities.create({ profile: { email: 'ops@x.test', username: 'ops' } })
    const own = await w.auth.sessions.create({ aal: 1, factors: [], identityId: w.customerId, kind: 'user' })

    await w.auth.sessions.revokeAllForIdentity(other.id, ALL_TENANTS)
    expect(await w.resolve(acting.sid)).not.toBeNull()

    // The operator's sign-out ends what they act in, and nothing the customer holds herself.
    await w.auth.sessions.revokeAllForIdentity(w.operatorId, ALL_TENANTS)
    expect(await w.resolve(acting.sid)).toBeNull()
    expect(await w.resolve(own.sid)).toMatchObject({ actingAs: null, identityId: w.customerId })
  })
})

describe('deleting the operator', () => {
  it.each([
    ['soft-deleted', (w: World) => w.auth.identities.softDelete(w.operatorId)],
    ['erased', (w: World) => w.auth.identities.erase(w.operatorId, { reason: 'left the company' })],
  ])('ends the impersonation once they are %s', async (_how, remove) => {
    const w = await world()
    const acting = await w.actAsCustomer()

    await remove(w)

    expect(await w.resolve(acting.sid)).toBeNull()
    // Refused, not only hidden: the row is gone, so a restored operator does not get the customer back.
    expect(await orNull(w.adapter.sessions.getByHash(sha256(acting.sid)))).toBeNull()
  })

  it('refuses to start one from a session of an operator who is gone', async () => {
    const w = await world()
    const realSid = await w.operatorSession()
    await w.auth.identities.softDelete(w.operatorId)

    await expect(
      w.auth.flows.impersonate({
        authorize: async () => true,
        realSid,
        reason: 'ticket 4412',
        targetIdentityId: w.customerId,
      }),
    ).rejects.toMatchObject({ code: 'AUTH_UNAUTHENTICATED' })
  })

  it('ends it on the JWT transport too, which reads no session row', async () => {
    const key = 'a-very-long-test-secret-that-is-32-bytes!'
    const transport = new JwtTransport({
      issuer: 'https://app.test',
      signKey: { key, kid: 'k1' },
      verifyKeys: [{ key, kid: 'k1' }],
    })
    const w = await world({ transport })
    const acting = await w.actAsCustomer()
    expect(acting.token).not.toBe(acting.sid)
    expect(await w.resolve(acting.token)).toMatchObject({ actingAs: { realIdentityId: w.operatorId } })

    await w.auth.identities.softDelete(w.operatorId)

    expect(await w.resolve(acting.token)).toBeNull()
  })
})

describe('a session store that cannot list what an operator acts in', () => {
  /** A store written for an earlier release: every method but the new one. */
  const withoutActingIndex = (base: Sessions.Store): Sessions.Store => ({
    create: (s) => base.create(s),
    delete: (id) => base.delete(id),
    deleteAllForIdentities: (ids) => base.deleteAllForIdentities(ids),
    deleteAllForIdentity: (id, ctx) => base.deleteAllForIdentity(id, ctx),
    deleteMany: (ids) => base.deleteMany(ids),
    gc: (now) => base.gc(now),
    getByHash: (hash) => base.getByHash(hash),
    listByIdentity: (id, ctx) => base.listByIdentity(id, ctx),
    update: (id, patch, expected) => base.update(id, patch, expected),
  })

  it('cannot open an impersonation, which signing the operator out could not end', async () => {
    const w = await world({ sessions: withoutActingIndex })
    const realSid = await w.operatorSession()

    await expect(
      w.auth.flows.impersonate({
        authorize: async () => true,
        realSid,
        reason: 'ticket 4412',
        targetIdentityId: w.customerId,
      }),
    ).rejects.toMatchObject({ code: 'AUTH_MISCONFIGURED' })
    // Refused before anything was written: the operator keeps the session they came in on.
    expect(await w.resolve(realSid)).toMatchObject({ identityId: w.operatorId })
    expect(await w.adapter.sessions.listByIdentity(w.customerId, ALL_TENANTS)).toEqual([])
  })

  it('CONTROL: still signs an identity out', async () => {
    const w = await world({ sessions: withoutActingIndex })
    const realSid = await w.operatorSession()

    await w.auth.sessions.revokeAllForIdentity(w.operatorId)

    expect(await w.resolve(realSid)).toBeNull()
  })
})
