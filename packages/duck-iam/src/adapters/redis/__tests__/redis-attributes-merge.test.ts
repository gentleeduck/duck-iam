import { describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode } from '../../../core/errors'
import type { IamRedis } from '../index'
import { IamRedisAdapter } from '../index'

// `setSubjectAttributes` must refuse to merge after a failed `GET`, which would replace the whole bag, and onto a blob
// it cannot read, which up to 6.0.0 it merged as `{}`, dropping a `suspended` beside the broken key.

/** Only the two commands the attribute path uses, with a breakable `GET`. */
class Client implements Partial<IamRedis.ILike> {
  failGet = false
  strings = new Map<string, string>()
  async get(key: string): Promise<string | null> {
    if (this.failGet) throw new Error('ECONNRESET: redis went away')
    return this.strings.get(key) ?? null
  }
  async set(key: string, value: string): Promise<unknown> {
    this.strings.set(key, value)
    return 'OK'
  }
}

/** Seeds `{suspended: true, tier: 'gold'}` and hands back the pieces. */
async function seeded() {
  const client = new Client()
  const errors: unknown[] = []
  const adapter = new IamRedisAdapter({ client: client as never, onPolicyError: (e) => errors.push(e) })
  await adapter.setSubjectAttributes('u1', { suspended: true, tier: 'gold' })
  // Read the key back rather than hard-coding the adapter's key layout.
  const key = [...client.strings.keys()][0]
  if (key === undefined) throw new Error('probe setup failed: nothing was stored')
  const stored = (): unknown => JSON.parse(client.strings.get(key) ?? 'null')
  return { adapter, client, errors, key, stored }
}

describe('redis setSubjectAttributes distinguishes corruption from a failed read', () => {
  it('CONTROL: a healthy merge keeps the attribute the caller did not mention', async () => {
    const { adapter, stored } = await seeded()
    await adapter.setSubjectAttributes('u1', { tier: 'silver' })
    expect(stored()).toEqual({ suspended: true, tier: 'silver' })
  })

  it('a failed GET refuses the write instead of replacing the bag', async () => {
    const { adapter, client, stored } = await seeded()
    client.failGet = true
    await expect(adapter.setSubjectAttributes('u1', { tier: 'silver' })).rejects.toThrow(/ECONNRESET/)
    client.failGet = false
    // `suspended` survives and `tier` is unchanged: a refused write lands nothing.
    expect(stored()).toEqual({ suspended: true, tier: 'gold' })
  })

  it('a failed GET is not swallowed into the policy-error channel', async () => {
    const { adapter, client, errors } = await seeded()
    client.failGet = true
    await adapter.setSubjectAttributes('u1', { tier: 'silver' }).catch(() => undefined)
    // A driver outage is not a policy problem, so it must not be reported there as if handled.
    expect(errors).toEqual([])
  })

  it.each([
    ['a key given twice', '{"suspended":true,"tier":"a","tier":"b"}'],
    ['text that is not JSON', '{"suspended":true,'],
    ['JSON that is not an object', '["suspended"]'],
    ['a value nested too deep, beside suspended', '{"suspended":true,"meta":{"deep":{"x":1}}}'],
  ])('refuses a partial write onto %s, and leaves the row as it was', async (_what, blob) => {
    const { adapter, client, key } = await seeded()
    client.strings.set(key, blob)
    const err = await adapter.setSubjectAttributes('u1', { tier: 'silver' }).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_ATTRIBUTES_CORRUPT')).toBe(true)
    expect(client.strings.get(key)).toBe(blob)
  })

  it('a refused write onto a corrupt blob still reports through onPolicyError', async () => {
    const { adapter, client, errors, key } = await seeded()
    client.strings.set(key, 'not json at all')
    await expect(adapter.setSubjectAttributes('u1', { tier: 'silver' })).rejects.toThrow('IAM_ATTRIBUTES_CORRUPT')
    expect(errors.length).toBeGreaterThan(0)
  })

  it('repairs a bag when the write names every key that does not read, and keeps the rest', async () => {
    const { adapter, client, key, stored } = await seeded()
    client.strings.set(key, '{"suspended":true,"meta":{"deep":{"x":1}}}')
    await adapter.setSubjectAttributes('u1', { meta: 'flat' })
    expect(stored()).toEqual({ meta: 'flat', suspended: true })
  })

  it('the corruption signal is matched by code, not the wrapped class, so a duplicated package copy still matches', async () => {
    const { adapter, client, key } = await seeded()
    client.strings.set(key, '["not an object"]')
    const err = await adapter.getSubjectAttributes('u1').then(
      () => null,
      (e: unknown) => e,
    )
    expect(err).toBeInstanceOf(Error)
    expect(hasIamErrorCode(err, 'IAM_ATTRIBUTES_CORRUPT')).toBe(true)
  })
})

// The merge was GET, merge, SET, so a suspension another writer set atomically between the two (redis.mdx's own Lua
// or WATCH advice) was overwritten by the merge built on the bag from before it.
describe('redis setSubjectAttributes with eval merges in one compare-and-set', () => {
  /** {@link Client} with `eval` for the adapter's compare-and-set, and a writer that can land after a `GET`. */
  class ScriptClient extends Client {
    afterGet: (() => void) | undefined
    evals = 0
    refuse = false
    override async get(key: string): Promise<string | null> {
      const held = await super.get(key)
      const after = this.afterGet
      this.afterGet = undefined
      after?.()
      return held
    }
    async eval(script: string, _numkeys: number, key: string, ...args: string[]): Promise<unknown> {
      this.evals++
      if (this.refuse) throw new Error("NOPERM User default has no permissions to run the 'eval' command")
      if (!script.includes("redis.call('SET', KEYS[1], ARGV[3])")) throw new Error(`unexpected script: ${script}`)
      const [present, expected, next] = args as [string, string, string]
      const held = this.strings.get(key) ?? null
      if (present === '0' ? held !== null : held !== expected) return 0
      this.strings.set(key, next)
      return 1
    }
  }

  const setup = async () => {
    const client = new ScriptClient()
    const adapter = new IamRedisAdapter({ client: client as never })
    await adapter.setSubjectAttributes('u1', { tier: 'gold' })
    const key = [...client.strings.keys()][0] as string
    return { adapter, client, key, stored: () => JSON.parse(client.strings.get(key) ?? 'null') as unknown }
  }

  it('keeps a suspension another writer set between its read and its write', async () => {
    const { adapter, client, key, stored } = await setup()
    client.afterGet = () => client.strings.set(key, JSON.stringify({ suspended: true, tier: 'gold' }))
    await adapter.setSubjectAttributes('u1', { tier: 'silver' })
    expect(stored()).toEqual({ suspended: true, tier: 'silver' })
    expect(client.evals).toBe(3)
  })

  it('keeps a bag another writer created between its read and its write', async () => {
    const client = new ScriptClient()
    const adapter = new IamRedisAdapter({ client: client as never })
    client.afterGet = () => client.strings.set('attrs:u2', JSON.stringify({ suspended: true }))
    await adapter.setSubjectAttributes('u2', { tier: 'silver' })
    expect(JSON.parse(client.strings.get('attrs:u2') ?? 'null')).toEqual({ suspended: true, tier: 'silver' })
  })

  it('falls back to GET and SET when the server refuses EVAL, and stops sending it', async () => {
    const { adapter, client, stored } = await setup()
    client.refuse = true
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      await adapter.setSubjectAttributes('u1', { tier: 'silver' })
      await adapter.setSubjectAttributes('u1', { seats: 3 })
      expect(stored()).toEqual({ seats: 3, tier: 'silver' })
      expect(warn).toHaveBeenCalledTimes(1)
      // One for the setup, one refused; the second merge sends none.
      expect(client.evals).toBe(2)
    } finally {
      warn.mockRestore()
    }
  })

  // The fallback SET was of a merge built before the refused script, so a suspension written in between was lost.
  it('keeps a write that landed between its read and the refused EVAL', async () => {
    const { adapter, client, key, stored } = await setup()
    client.refuse = true
    client.afterGet = () => client.strings.set(key, JSON.stringify({ suspended: true, tier: 'gold' }))
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      await adapter.setSubjectAttributes('u1', { tier: 'silver' })
    } finally {
      warn.mockRestore()
    }
    expect(stored()).toEqual({ suspended: true, tier: 'silver' })
  })

  // A blob whose bytes this client reads as other text never compares equal in the script, so every try failed the
  // same way: the write, a suspension perhaps, must end in a named error, not a loop or a silent drop.
  it('refuses, and reports, a blob that never reads back as stored', async () => {
    const client = new ScriptClient()
    const errors: string[] = []
    const adapter = new IamRedisAdapter({
      client: client as never,
      onPolicyError: (err) => {
        errors.push(err.message)
      },
    })
    client.strings.set('attrs:u3', '{"tier":"gold"}')
    // The script sees bytes the client never hands back as they are.
    client.eval = async () => {
      client.evals++
      return 0
    }
    await expect(adapter.setSubjectAttributes('u3', { suspended: true })).rejects.toThrow(
      'do not read back as they are stored',
    )
    expect(client.evals).toBe(1)
    expect(errors.join('\n')).toContain('do not read back as they are stored')
    expect(client.strings.get('attrs:u3')).toBe('{"tier":"gold"}')
  })

  it('gives up with nothing written when the bag keeps changing under it', async () => {
    const client = new ScriptClient()
    const adapter = new IamRedisAdapter({ client: client as never })
    let n = 0
    const realGet = client.get.bind(client)
    client.get = async (key: string) => {
      const held = await realGet(key)
      client.strings.set(key, JSON.stringify({ n: n++ }))
      return held
    }
    await expect(adapter.setSubjectAttributes('u4', { suspended: true })).rejects.toThrow('5 times running')
    expect(client.evals).toBe(5)
  })
})
