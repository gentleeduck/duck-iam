import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamHttpAdapter } from '../index'

// A dangling timeout timer keeps the event loop alive and aborts an already-settled controller.
describe('IamHttpAdapter per-request timeout timer', () => {
  afterEach(() => vi.useRealTimers())

  it('clears the timer once the request settles', async () => {
    vi.useFakeTimers()
    const fetch = vi.fn(async () => Response.json([]))
    const adapter = new IamHttpAdapter({ baseUrl: 'https://api.example.com', fetch, timeoutMs: 5_000 })
    await adapter.listPolicies()
    expect(vi.getTimerCount()).toBe(0)
  })

  it('clears the timer when the request fails', async () => {
    vi.useFakeTimers()
    const fetch = vi.fn(async () => new Response('nope', { status: 400 }))
    const adapter = new IamHttpAdapter({ baseUrl: 'https://api.example.com', fetch, timeoutMs: 5_000 })
    await expect(adapter.listPolicies()).rejects.toThrow()
    expect(vi.getTimerCount()).toBe(0)
  })
})

// With `timeoutMs: 0` nothing bounds a half-open probe but the caller's signal, and admin writes carry none: a write
// that never answered held the slot, and every check was refused as half-open-busy until it did.
describe('IamHttpAdapter half-open probe with timeoutMs 0', () => {
  const down = () => Object.assign(new Error('down'), { code: 'ECONNREFUSED' })
  const codeOf = (p: Promise<unknown>) =>
    p.then(
      () => 'ok',
      (e: { meta?: { state?: string } }) => e.meta?.state ?? 'other',
    )

  it('opens the circuit again once the probe has hung for a cooldown, then lets a new probe through', async () => {
    let calls = 0
    const fetch = vi.fn(async () => {
      calls++
      if (calls === 1) throw down()
      // The probe: a write that never answers.
      if (calls === 2) return new Promise<Response>(() => {})
      return Response.json([])
    }) as unknown as typeof globalThis.fetch
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://api.example.com',
      circuitBreakerCooldownMs: 40,
      circuitBreakerThreshold: 1,
      fetch,
      retries: 0,
      timeoutMs: 0,
    })
    await expect(adapter.listPolicies()).rejects.toThrow(/down/)
    await new Promise((r) => setTimeout(r, 50))
    void adapter.revokeRole('u', 'banned').catch(() => {})
    expect(await codeOf(adapter.listPolicies())).toBe('half-open-busy')
    await new Promise((r) => setTimeout(r, 50))
    // A cooldown on, the hung probe counts as failed: the circuit is open again, for one more cooldown.
    expect(await codeOf(adapter.listPolicies())).toBe('open')
    await new Promise((r) => setTimeout(r, 50))
    expect(await adapter.listPolicies()).toEqual([])
  })

  it('a probe that hung and then fails late does not free the slot of the probe after it', async () => {
    let calls = 0
    let failFirstProbe: ((err: unknown) => void) | undefined
    const fetch = vi.fn(async () => {
      calls++
      if (calls <= 5) throw down()
      if (calls === 6) {
        return new Promise<Response>((_resolve, reject) => {
          failFirstProbe = reject
        })
      }
      // The second probe hangs too.
      return new Promise<Response>(() => {})
    }) as unknown as typeof globalThis.fetch
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://api.example.com',
      circuitBreakerCooldownMs: 40,
      circuitBreakerThreshold: 5,
      fetch,
      retries: 0,
      timeoutMs: 0,
    })
    for (let i = 0; i < 5; i++) await expect(adapter.listPolicies()).rejects.toThrow(/down/)
    await new Promise((r) => setTimeout(r, 50))
    void adapter.revokeRole('u', 'banned').catch(() => {})
    await new Promise((r) => setTimeout(r, 50))
    expect(await codeOf(adapter.listPolicies())).toBe('open')
    await new Promise((r) => setTimeout(r, 50))
    void adapter.revokeRole('u', 'other').catch(() => {})
    failFirstProbe?.(down())
    await new Promise((r) => setTimeout(r, 5))
    expect(await codeOf(adapter.listPolicies())).toBe('half-open-busy')
  })
})

// A write whose headers() hung past timeoutMs was marked unsent and tried again after the backoff, so it went out
// after the engine had reported it timed out, and could land after the caller's revoke. Admin writes carry no signal,
// so the adapter bounds a write's tries by timeoutMs from the call's start.
describe('IamHttpAdapter write retries and the time a caller waits', () => {
  const ok = () => new Response(null, { status: 204 })

  it('does not send a write again once its first try took timeoutMs', async () => {
    let headerCalls = 0
    const fetch = vi.fn(async () => ok())
    const adapter = new IamHttpAdapter({
      backoffMs: 1,
      baseUrl: 'https://api.example.com',
      fetch,
      headers: () => {
        headerCalls++
        return headerCalls === 1 ? new Promise<Record<string, string>>(() => {}) : {}
      },
      retries: 2,
      timeoutMs: 30,
    })
    await expect(adapter.assignRole('u', 'admin')).rejects.toThrow('timed out after 30ms')
    await new Promise((r) => setTimeout(r, 60))
    expect(fetch).not.toHaveBeenCalled()
  })

  it('CONTROL: still sends a write again after a refused connection', async () => {
    let calls = 0
    const fetch = vi.fn(async () => {
      calls++
      if (calls === 1) throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } })
      return ok()
    })
    const adapter = new IamHttpAdapter({ backoffMs: 1, baseUrl: 'https://api.example.com', fetch, retries: 2 })
    await adapter.assignRole('u', 'admin')
    expect(fetch).toHaveBeenCalledTimes(2)
  })

  it('ends the backoff when the caller gives up, and sends nothing more', async () => {
    let calls = 0
    const fetch = vi.fn(async () => {
      calls++
      if (calls === 1) throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } })
      return Response.json([])
    })
    const adapter = new IamHttpAdapter({ backoffMs: 5_000, baseUrl: 'https://api.example.com', fetch, retries: 2 })
    const ctrl = new AbortController()
    setTimeout(() => ctrl.abort(new Error('caller gave up')), 20)
    const started = Date.now()
    await expect(adapter.listPolicies({ signal: ctrl.signal })).rejects.toThrow('fetch failed')
    expect(Date.now() - started).toBeLessThan(1_000)
    expect(fetch).toHaveBeenCalledTimes(1)
  })
})
