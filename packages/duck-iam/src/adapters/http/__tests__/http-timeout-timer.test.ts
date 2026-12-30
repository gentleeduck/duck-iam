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

  const refused = () => Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } })

  // Each try had a whole timeoutMs of its own, so a second try whose headers() answered past the call's deadline
  // still went out.
  it('does not send a second try whose headers() answers after the deadline of the whole call', async () => {
    let headerCalls = 0
    const fetch = vi.fn(async () => {
      // Refused, but only after 30 ms of the call's 60.
      await new Promise((r) => setTimeout(r, 30))
      throw refused()
    })
    const adapter = new IamHttpAdapter({
      backoffMs: 1,
      baseUrl: 'https://api.example.com',
      fetch,
      headers: async () => {
        headerCalls++
        // The second try's token comes 40 ms on: within a timeoutMs of its own, past the call's.
        if (headerCalls === 2) await new Promise((r) => setTimeout(r, 40))
        return {}
      },
      retries: 2,
      timeoutMs: 60,
    })
    await expect(adapter.assignRole('u', 'admin')).rejects.toThrow()
    await new Promise((r) => setTimeout(r, 60))
    expect(headerCalls).toBe(2)
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('does not send a try whose headers() held the event loop past the deadline', async () => {
    let headerCalls = 0
    const fetch = vi.fn(async () => {
      throw refused()
    })
    const adapter = new IamHttpAdapter({
      backoffMs: 1,
      baseUrl: 'https://api.example.com',
      fetch,
      headers: () => {
        headerCalls++
        if (headerCalls === 2) {
          // No timer runs while this spins, so only the clock can tell the deadline has passed.
          const until = performance.now() + 40
          while (performance.now() < until) {}
        }
        return {}
      },
      retries: 2,
      timeoutMs: 30,
    })
    await expect(adapter.assignRole('u', 'admin')).rejects.toThrow('timed out after 30ms')
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('tries a write once with timeoutMs 0, since nothing bounds it', async () => {
    const fetch = vi.fn(async () => {
      throw refused()
    })
    const adapter = new IamHttpAdapter({
      backoffMs: 1,
      baseUrl: 'https://api.example.com',
      fetch,
      retries: 2,
      timeoutMs: 0,
    })
    await expect(adapter.assignRole('u', 'admin')).rejects.toThrow('fetch failed')
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('CONTROL: still tries a read again with timeoutMs 0', async () => {
    let calls = 0
    const fetch = vi.fn(async () => {
      calls++
      if (calls === 1) throw refused()
      return Response.json([])
    })
    const adapter = new IamHttpAdapter({
      backoffMs: 1,
      baseUrl: 'https://api.example.com',
      fetch,
      retries: 2,
      timeoutMs: 0,
    })
    expect(await adapter.listPolicies()).toEqual([])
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

// SECURITY: a write took no signal, so one the engine had already reported as timed out was still sent, after its
// headers() answered, and could land after the caller's later revoke of the same grant.
describe('IamHttpAdapter writes and the signal their options carry', () => {
  const ok = () => new Response(null, { status: 204 })

  it('sends no write whose signal has already aborted', async () => {
    const fetch = vi.fn(async () => ok())
    const headers = vi.fn(() => ({}))
    const adapter = new IamHttpAdapter({ baseUrl: 'https://api.example.com', fetch, headers, retries: 2 })
    const signal = AbortSignal.abort(new Error('gave up'))
    const calls = [
      () => adapter.assignRole('u', 'admin', undefined, { signal }),
      () => adapter.revokeRole('u', 'admin', undefined, { signal }),
      () => adapter.savePolicy({ algorithm: 'deny-overrides', id: 'p', name: 'p', rules: [] }, { signal }),
      () => adapter.deletePolicy('p', { signal }),
      () => adapter.saveRole({ id: 'r', name: 'r', permissions: [] }, { signal }),
      () => adapter.deleteRole('r', { signal }),
      () => adapter.setSubjectAttributes('u', { plan: 'pro' }, { signal }),
    ]
    for (const call of calls) await expect(call()).rejects.toThrow('gave up')
    expect(fetch).not.toHaveBeenCalled()
  })

  it('sends no write whose signal aborts while its headers() is pending', async () => {
    const fetch = vi.fn(async () => ok())
    let answer: (headers: Record<string, string>) => void = () => {}
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://api.example.com',
      fetch,
      headers: () => new Promise<Record<string, string>>((resolve) => (answer = resolve)),
      retries: 2,
      timeoutMs: 0,
    })
    const ctrl = new AbortController()
    const write = adapter.assignRole('u', 'admin', undefined, { signal: ctrl.signal })
    await new Promise((r) => setTimeout(r, 5))
    ctrl.abort(new Error('gave up'))
    answer({})
    await expect(write).rejects.toThrow('gave up')
    await new Promise((r) => setTimeout(r, 20))
    expect(fetch).not.toHaveBeenCalled()
  })

  it('CONTROL: sends a write whose signal has not aborted', async () => {
    const fetch = vi.fn(async () => ok())
    const adapter = new IamHttpAdapter({ baseUrl: 'https://api.example.com', fetch })
    await adapter.assignRole('u', 'admin', undefined, { signal: new AbortController().signal })
    expect(fetch).toHaveBeenCalledTimes(1)
  })
})

// SECURITY: a request already on the wire is left to its own timeoutMs, so the engine still hears when a write it gave
// up on lands, and clears its caches then. Aborted, a revoke the server applied late left the grant cached.
describe('IamHttpAdapter writes already sent when their signal aborts', () => {
  it('lets the request run on under timeoutMs, and settles with its answer', async () => {
    const seen: boolean[] = []
    const fetch = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      await new Promise((r) => setTimeout(r, 30))
      seen.push(init?.signal?.aborted === true)
      return new Response(null, { status: 204 })
    })
    const adapter = new IamHttpAdapter({ baseUrl: 'https://api.example.com', fetch, timeoutMs: 1000 })
    const ctrl = new AbortController()
    const write = adapter.revokeRole('u', 'admin', undefined, { signal: ctrl.signal })
    await new Promise((r) => setTimeout(r, 5))
    ctrl.abort(new Error('gave up'))
    await expect(write).resolves.toBeUndefined()
    expect(seen).toEqual([false])
  })
})

// SECURITY: a caller that gave up, as a client that disconnected, counted as a server that failed, so enough of them
// opened the circuit and every check was refused while the server was well.
describe('IamHttpAdapter circuit breaker and a caller that gives up', () => {
  const hanging = () => new Promise<Record<string, string>>(() => {})

  it('does not open for writes whose caller gave up before they were sent', async () => {
    const fetch = vi.fn(async () => new Response(null, { status: 204 }))
    let hang = true
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://api.example.com',
      circuitBreakerThreshold: 2,
      fetch,
      headers: () => (hang ? hanging() : {}),
      timeoutMs: 0,
    })
    for (let i = 0; i < 3; i++) {
      const ctrl = new AbortController()
      const write = adapter.assignRole('u', 'admin', undefined, { signal: ctrl.signal })
      await new Promise((r) => setTimeout(r, 2))
      ctrl.abort(new Error('gave up'))
      await expect(write).rejects.toThrow('gave up')
    }
    hang = false
    await adapter.assignRole('u', 'admin')
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('frees the half-open probe a caller gave up on, without counting it', async () => {
    let fail = true
    const fetch = vi.fn(async () => {
      if (fail) throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } })
      return new Response(null, { status: 204 })
    })
    let hang = false
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://api.example.com',
      circuitBreakerCooldownMs: 20,
      circuitBreakerThreshold: 1,
      fetch,
      headers: () => (hang ? hanging() : {}),
      retries: 0,
    })
    await expect(adapter.assignRole('u', 'admin')).rejects.toThrow()
    await new Promise((r) => setTimeout(r, 30))
    hang = true
    const ctrl = new AbortController()
    const probe = adapter.assignRole('u', 'admin', undefined, { signal: ctrl.signal })
    await new Promise((r) => setTimeout(r, 2))
    ctrl.abort(new Error('gave up'))
    await expect(probe).rejects.toThrow('gave up')
    hang = false
    fail = false
    await expect(adapter.assignRole('u', 'admin')).resolves.toBeUndefined()
  })

  it('CONTROL: still opens for requests that time out on the server', async () => {
    const fetch = vi.fn(
      (_url: string | URL | Request, init?: RequestInit) =>
        new Promise<Response>((_, reject) =>
          init?.signal?.addEventListener('abort', () => reject(init.signal?.reason)),
        ),
    )
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://api.example.com',
      circuitBreakerThreshold: 2,
      fetch,
      retries: 0,
      timeoutMs: 5,
    })
    for (let i = 0; i < 2; i++) await expect(adapter.assignRole('u', 'admin')).rejects.toThrow('timed out')
    await expect(adapter.assignRole('u', 'admin')).rejects.toThrow('IAM_HTTP_CIRCUIT_OPEN')
    expect(fetch).toHaveBeenCalledTimes(2)
  })
})
