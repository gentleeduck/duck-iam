/** A store that keeps a revoke mark refuses a session minted before its identity's last revoke. A row someone acts
 *  in belongs to the person acted as, so the same mark has to be read for its operator too, or an impersonation
 *  written while the operator was being signed out outlives the sign-out. */
import { describe, expect, it } from 'vitest'
import { MemoryAdapter } from '~/adapters/memory'
import { orNull } from '~/core/answer'
import { sha256 } from '~/core/crypto'
import { FakeRedis } from '~/core/drivers/redis-like'
import type { Sessions } from '~/core/sessions/sessions.types'
import { ALL_TENANTS } from '~/core/tenant'
import { RedisSessionImpl } from '../sessions.redis'

const OPERATOR = 'operator-1'
const CUSTOMER = 'customer-1'

/** A row `OPERATOR` acts in as `CUSTOMER`, minted `bornMsAgo` ago. */
function actingRow(bornMsAgo: number): Sessions.Me {
  const now = Date.now()
  const born = new Date(now - bornMsAgo)
  const exp = new Date(now + 60_000)
  return {
    aal: 1,
    absoluteExpiresAt: exp,
    actingAs: { expiresAt: exp, realIdentityId: OPERATOR, reason: 'support', startedAt: born },
    createdAt: born,
    csrfHash: null,
    expiresAt: exp,
    factors: [],
    fingerprint: null,
    fresh: true,
    id: sha256(`sid-${Math.random()}`),
    identityId: CUSTOMER,
    ip: null,
    kind: 'user',
    rotatedAt: born,
    tenantId: null,
    updatedAt: born,
    userAgent: null,
  }
}

/** A FakeRedis that runs `between` once, just before the session record itself is written. */
class SeamedRedis extends FakeRedis {
  between: (() => Promise<void>) | undefined

  override async set(key: string, value: string, opts: { ex?: number; nx?: boolean } = {}): Promise<'OK' | null> {
    const hook = key.startsWith('test:sess:') ? this.between : undefined
    this.between = undefined
    await hook?.()
    return super.set(key, value, opts)
  }
}

describe('the Redis store', () => {
  const build = () => {
    const redis = new SeamedRedis()
    return { redis, store: new RedisSessionImpl({ prefix: 'test', redis }) }
  }

  it('refuses a row minted before its operator was signed out, and leaves no index entry behind', async () => {
    const { redis, store } = build()
    await store.deleteAllForIdentity(OPERATOR)
    const row = actingRow(60_000)

    await expect(store.create(row)).rejects.toMatchObject({ code: 'AUTH_STALE_WRITE' })

    expect(await orNull(store.getByHash(row.id))).toBeNull()
    expect(await redis.smembers(`test:idx:acting:${OPERATOR}`)).toEqual([])
    expect(await redis.smembers(`test:idx:identity:${CUSTOMER}`)).toEqual([])
  })

  it('sees a sign-out that lands between the index write and the record write', async () => {
    const { redis, store } = build()
    const row = actingRow(60_000)
    let listed: Sessions.Me[] | null = null
    // The sign-out marks the operator and lists what they act in while the record is not written yet.
    redis.between = async () => {
      await store.deleteAllForIdentity(OPERATOR)
      listed = await store.listActingBy(OPERATOR, ALL_TENANTS)
    }

    await expect(store.create(row)).rejects.toMatchObject({ code: 'AUTH_STALE_WRITE' })

    expect(listed).toEqual([])
    expect(await orNull(store.getByHash(row.id))).toBeNull()
    expect(await store.listActingBy(OPERATOR, ALL_TENANTS)).toEqual([])
  })

  it('refuses when the operator mark cannot be read', async () => {
    const { redis, store } = build()
    await redis.set(`test:revokedAt:${OPERATOR}`, 'not-a-number')

    await expect(store.create(actingRow(60_000))).rejects.toMatchObject({ code: 'AUTH_STALE_WRITE' })
  })

  it('CONTROL: writes a row minted after the operator was last signed out', async () => {
    const { redis, store } = build()
    await redis.set(`test:revokedAt:${OPERATOR}`, String(Date.now() - 120_000))
    const row = actingRow(60_000)

    await store.create(row)

    await expect(store.getByHash(row.id)).resolves.toMatchObject({ actingAs: { realIdentityId: OPERATOR } })
  })
})

describe('the memory store', () => {
  it('refuses a row minted before its operator was signed out', async () => {
    const { sessions } = new MemoryAdapter()
    await sessions.deleteAllForIdentity(OPERATOR)
    const row = actingRow(60_000)

    await expect(sessions.create(row)).rejects.toMatchObject({ code: 'AUTH_STALE_WRITE' })

    expect(await orNull(sessions.getByHash(row.id))).toBeNull()
  })

  it('refuses it after a sign-out of several identities too', async () => {
    const { sessions } = new MemoryAdapter()
    await sessions.deleteAllForIdentities([OPERATOR])

    await expect(sessions.create(actingRow(60_000))).rejects.toMatchObject({ code: 'AUTH_STALE_WRITE' })
  })

  it('CONTROL: writes a row minted after the operator was last signed out', async () => {
    const { sessions } = new MemoryAdapter()
    await sessions.deleteAllForIdentity(OPERATOR)
    const row = actingRow(-1000)

    await sessions.create(row)

    await expect(sessions.getByHash(row.id)).resolves.toMatchObject({ actingAs: { realIdentityId: OPERATOR } })
  })
})
