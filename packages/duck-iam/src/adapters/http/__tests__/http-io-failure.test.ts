import { describe, expect, it, vi } from 'vitest'
import { IamEngine } from '../../../core/engine'
import { hasIamErrorCode } from '../../../core/errors'
import { type IamHttp, IamHttpAdapter } from '../index'

async function rejectsWithCode(
  p: Promise<unknown>,
  code: 'IAM_HTTP_RESPONSE_TOO_LARGE' | 'IAM_HTTP_RESPONSE_ERROR' | 'IAM_HTTP_CIRCUIT_OPEN',
): Promise<boolean> {
  const err = await p.then(
    () => undefined,
    (e: unknown) => e,
  )
  return hasIamErrorCode(err, code)
}

type A = 'read'
type R = 'post'
type Ro = 'viewer'
type S = 'org-1'

const BASE: Pick<IamHttp.IConfig, 'allowedHosts' | 'baseUrl'> = {
  allowedHosts: ['api.example.com'],
  baseUrl: 'https://api.example.com',
}

/** Response whose body is exposed as a chunked ReadableStream reader. */
function streamResponse(chunks: Uint8Array[], status = 200): Response {
  let i = 0
  const reader = {
    async cancel() {},
    async read(): Promise<{ done: boolean; value: Uint8Array | undefined }> {
      const chunk = chunks[i++]
      return chunk === undefined ? { done: true, value: undefined } : { done: false, value: chunk }
    },
  }
  return {
    body: { getReader: () => reader },
    json: async () => {
      throw new Error('json() must not be used when a body stream exists')
    },
    ok: status >= 200 && status < 300,
    status,
    text: async () => {
      throw new Error('text() must not be used when a body stream exists')
    },
  } as unknown as Response
}

function rejectingFetch(err: unknown): { fetch: typeof globalThis.fetch; count: () => number } {
  let calls = 0
  const fetch = vi.fn(async () => {
    calls++
    throw err
  })
  return { count: () => calls, fetch: fetch as unknown as typeof globalThis.fetch }
}

describe('IamHttpAdapter I/O failure handling', () => {
  describe('malformed payload', () => {
    it('rejects when a 200 response body is not JSON (never resolves to an empty list)', async () => {
      const fetch = vi.fn(async () => ({
        json: async () => JSON.parse('not json at all'),
        ok: true,
        status: 200,
        text: async () => 'not json at all',
      })) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch, retries: 0, timeoutMs: 0 })
      await expect(adapter.listPolicies()).rejects.toThrow()
    })

    it('rejects when a streamed 200 body is not JSON', async () => {
      const chunks = [new TextEncoder().encode('{"broken":')]
      const fetch = vi.fn(async () => streamResponse(chunks)) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch, retries: 0, timeoutMs: 0 })
      await expect(adapter.listPolicies()).rejects.toThrow(SyntaxError)
    })

    it('reassembles a multi-chunk stream, including a multi-byte char split across chunks', async () => {
      const policy = {
        id: 'p-ü-1',
        name: 'ü',
        algorithm: 'deny-overrides',
        rules: [
          { id: 'r', effect: 'allow', priority: 1, actions: ['read'], resources: ['post'], conditions: { all: [] } },
        ],
      }
      const full = new TextEncoder().encode(JSON.stringify([policy]))
      // Split mid-way so the 2-byte `ü` straddles the chunk boundary.
      const cut = full.indexOf(0xc3) + 1
      const fetch = vi.fn(async () =>
        streamResponse([full.slice(0, cut), full.slice(cut)]),
      ) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch, retries: 0, timeoutMs: 0 })
      expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['p-ü-1'])
    })

    it('rejects a streamed body larger than the 4 MiB cap', async () => {
      const chunk = new Uint8Array(1024 * 1024)
      chunk.fill(0x20)
      const fetch = vi.fn(async () =>
        streamResponse([chunk, chunk, chunk, chunk, chunk]),
      ) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch, retries: 0, timeoutMs: 0 })
      expect(await rejectsWithCode(adapter.listPolicies(), 'IAM_HTTP_RESPONSE_TOO_LARGE')).toBe(true)
    })

    it('caps a streamed error body at 200 chars', async () => {
      const chunk = new TextEncoder().encode('E'.repeat(4096))
      const fetch = vi.fn(async () => streamResponse([chunk, chunk, chunk], 400)) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch, retries: 0, timeoutMs: 0 })
      const err = await adapter.listPolicies().then(
        () => undefined,
        (e: unknown) => e,
      )
      if (!hasIamErrorCode(err, 'IAM_HTTP_RESPONSE_ERROR')) throw new Error('expected IAM_HTTP_RESPONSE_ERROR')
      expect(err.meta.status).toBe(400)
      expect(err.meta.body).toContain('...(truncated)')
    })
  })

  describe('connection failure', () => {
    it.each(['ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'ENOTFOUND'])(
      'retries %s up to the budget then surfaces the error',
      async (code) => {
        const err = Object.assign(new Error(`connect ${code}`), { code })
        const { count, fetch } = rejectingFetch(err)
        const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, backoffMs: 1, fetch, retries: 2, timeoutMs: 0 })
        await expect(adapter.getSubjectRoles('user-1')).rejects.toThrow(new RegExp(code))
        expect(count()).toBe(3)
      },
    )

    it('does not retry a non-transient rejection', async () => {
      const { count, fetch } = rejectingFetch(new Error('programmer error'))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, backoffMs: 1, fetch, retries: 3, timeoutMs: 0 })
      await expect(adapter.listPolicies()).rejects.toThrow(/programmer error/)
      expect(count()).toBe(1)
    })

    it('a connection failure never degrades to an empty role list', async () => {
      const err = Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
      const { fetch } = rejectingFetch(err)
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, backoffMs: 1, fetch, retries: 0, timeoutMs: 0 })
      await expect(adapter.getSubjectRoles('user-1')).rejects.toThrow()
      await expect(adapter.getSubjectScopedRoles('user-1')).rejects.toThrow()
      await expect(adapter.getSubjectAttributes('user-1')).rejects.toThrow()
    })
  })

  describe('per-request timeout', () => {
    /** Never answers; rejects when its signal aborts, as a real `fetch` does. */
    const hangingFetch = vi.fn(
      (_url: string, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            const err = new Error('The operation was aborted')
            err.name = 'AbortError'
            reject(err)
          })
        }),
    ) as unknown as typeof globalThis.fetch

    // The adapter's own reason, as Node's fetch gives it, whatever error the fetch rejects with.
    it('aborts a hung request and surfaces the failure', async () => {
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch: hangingFetch, retries: 0, timeoutMs: 20 })
      await expect(adapter.listPolicies()).rejects.toThrow('timed out after 20ms')
    })

    it('a caller that gives up aborts the request before the timeout does', async () => {
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch: hangingFetch, retries: 0, timeoutMs: 60_000 })
      const caller = new AbortController()
      const read = adapter.listPolicies({ signal: caller.signal })
      caller.abort()
      await expect(read).rejects.toThrow(/aborted/)
    })

    it('timeoutMs: 0 attaches no timeout signal', async () => {
      let sawSignal: AbortSignal | null | undefined
      const fetch = vi.fn(async (_url: string, init?: RequestInit) => {
        sawSignal = init?.signal
        return { json: async () => [], ok: true, status: 200, text: async () => '[]' } as unknown as Response
      }) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch, retries: 0, timeoutMs: 0 })
      expect(await adapter.listPolicies()).toEqual([])
      expect(sawSignal).toBeUndefined()
    })

    it('forwards a caller-supplied signal to fetch', async () => {
      let sawSignal: AbortSignal | null | undefined
      const fetch = vi.fn(async (_url: string, init?: RequestInit) => {
        sawSignal = init?.signal
        return { json: async () => [], ok: true, status: 200, text: async () => '[]' } as unknown as Response
      }) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch, retries: 0, timeoutMs: 0 })
      const ctrl = new AbortController()
      await adapter.listPolicies({ signal: ctrl.signal })
      expect(sawSignal).toBe(ctrl.signal)
    })
  })

  // `timeoutMs` used to stop at the headers: a server that sent them and then stalled held the read until the engine's
  // `adapterTimeoutMs`, and the read was never retried.
  describe('the body is part of the request timeoutMs bounds', () => {
    /** Sends its headers and the first byte of the body, then nothing; the body errors on abort, as a real `fetch` does. */
    function stalledBodyFetch(status = 200): { fetch: typeof globalThis.fetch; count: () => number } {
      let calls = 0
      const fetch = vi.fn(async (_url: string, init?: RequestInit) => {
        calls++
        const signal = init?.signal
        const body = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('['))
            signal?.addEventListener('abort', () => controller.error(signal.reason))
          },
        })
        return new Response(body, { status })
      })
      return { count: () => calls, fetch: fetch as unknown as typeof globalThis.fetch }
    }

    /** Settles as `p` does, or rejects after `ms`, so a read that never ends fails with a reason, not the test timeout. */
    function within<T>(p: Promise<T>, ms: number): Promise<T> {
      let timer: ReturnType<typeof setTimeout> | undefined
      const deadline = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error(`still reading after ${ms} ms`)), ms)
      })
      return Promise.race([p, deadline]).finally(() => clearTimeout(timer))
    }

    it('aborts a body that stalls after the headers once timeoutMs runs out', async () => {
      const { fetch } = stalledBodyFetch()
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch, retries: 0, timeoutMs: 20 })
      await expect(within(adapter.listPolicies(), 2_000)).rejects.toThrow('timed out after 20ms')
    })

    it('retries a stalled body the way it retries a stalled request', async () => {
      const { count, fetch } = stalledBodyFetch()
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, backoffMs: 1, fetch, retries: 2, timeoutMs: 20 })
      await expect(within(adapter.getSubjectRoles('user-1'), 2_000)).rejects.toThrow('timed out after 20ms')
      expect(count()).toBe(3)
    })

    it('bounds the capped read of an error body too, and still does not retry the 4xx', async () => {
      const { count, fetch } = stalledBodyFetch(403)
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, backoffMs: 1, fetch, retries: 2, timeoutMs: 20 })
      const err = await within(adapter.listRoles(), 2_000).then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(String(err)).toContain('IAM_HTTP_RESPONSE_ERROR')
      expect(hasIamErrorCode(err, 'IAM_HTTP_RESPONSE_ERROR') && err.meta.status).toBe(403)
      expect(count()).toBe(1)
    })

    it('denies the check at timeoutMs rather than at the engine timeout', async () => {
      const { fetch } = stalledBodyFetch()
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch, retries: 0, timeoutMs: 20 })
      const engine = new IamEngine({ adapter, adapterTimeoutMs: 60_000, cacheTTL: 0 })
      expect(await within(engine.can('user-1', 'read', { attributes: {}, type: 'post' }), 2_000)).toBe(false)
    })

    it('counts a stalled body as a failure for the circuit breaker, as it counts a stalled request', async () => {
      const { count, fetch } = stalledBodyFetch()
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        circuitBreakerCooldownMs: 60_000,
        circuitBreakerThreshold: 1,
        fetch,
        retries: 0,
        timeoutMs: 20,
      })
      await expect(within(adapter.listPolicies(), 2_000)).rejects.toThrow('timed out after 20ms')
      expect(await rejectsWithCode(adapter.listPolicies(), 'IAM_HTTP_CIRCUIT_OPEN')).toBe(true)
      expect(count()).toBe(1)
    })

    // Reading the body inside the attempt must not change what the breaker counts: the server answered.
    it.each([
      ['a 4xx', () => new Response('nope', { status: 403 })],
      ['a body that is not JSON', () => new Response('not json', { status: 200 })],
    ])('still counts %s as an answer, so the circuit stays closed', async (_name, answer) => {
      const fetch = vi.fn(async () => answer()) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        circuitBreakerCooldownMs: 60_000,
        circuitBreakerThreshold: 1,
        fetch,
        retries: 2,
        timeoutMs: 20,
      })
      for (let i = 0; i < 3; i++) {
        const err = await adapter.listPolicies().then(
          () => undefined,
          (e: unknown) => e,
        )
        expect(hasIamErrorCode(err, 'IAM_HTTP_CIRCUIT_OPEN')).toBe(false)
        expect(err).toBeInstanceOf(Error)
      }
      expect(fetch).toHaveBeenCalledTimes(3)
    })
  })

  // Node's own fetch, asked for `redirect: 'error'`, loses the link between the signal and the request when a garbage
  // collection runs while the body is read. The abort then never reached the body, and the read went on past `timeoutMs`
  // until the engine's `adapterTimeoutMs`, or for good when that is 0.
  describe('timeoutMs holds without the help of fetch', () => {
    /** A body that sends `[` and then nothing, and does not end when the signal aborts. */
    function deafBody(): { body: ReadableStream<Uint8Array>; cancelled: () => boolean } {
      let cancelled = false
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('['))
        },
        cancel() {
          cancelled = true
        },
      })
      return { body, cancelled: () => cancelled }
    }

    /** A fetch whose answers ignore the signal; each body is a {@link deafBody}. */
    function deafBodyFetch(status = 200) {
      const bodies: Array<ReturnType<typeof deafBody>> = []
      const fetch = vi.fn(async () => {
        const deaf = deafBody()
        bodies.push(deaf)
        return new Response(deaf.body, { status })
      })
      return { bodies, fetch: fetch as unknown as typeof globalThis.fetch }
    }

    /** Settles as `p` does, or rejects after `ms`, so a read that never ends fails with a reason, not the test timeout. */
    function within<T>(p: Promise<T>, ms: number): Promise<T> {
      let timer: ReturnType<typeof setTimeout> | undefined
      const deadline = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error(`still reading after ${ms} ms`)), ms)
      })
      return Promise.race([p, deadline]).finally(() => clearTimeout(timer))
    }

    it('aborts the read of a body that ignores the signal at timeoutMs, and cancels the body', async () => {
      const { bodies, fetch } = deafBodyFetch()
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch, retries: 0, timeoutMs: 20 })
      await expect(within(adapter.listPolicies(), 2_000)).rejects.toThrow('timed out after 20ms')
      // Cancelling the body is what closes the connection when the abort did not reach it.
      expect(bodies.map((b) => b.cancelled())).toEqual([true])
    })

    it('bounds the capped read of an error body that ignores the signal, and does not retry the 4xx', async () => {
      const { bodies, fetch } = deafBodyFetch(403)
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, backoffMs: 1, fetch, retries: 2, timeoutMs: 20 })
      const err = await within(adapter.listRoles(), 2_000).then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_HTTP_RESPONSE_ERROR') && err.meta.status).toBe(403)
      expect(bodies).toHaveLength(1)
    })

    it('aborts a request whose fetch ignores the signal, and cancels the answer that comes late', async () => {
      const late = deafBody()
      let answer: (() => void) | undefined
      const fetch = vi.fn(
        () =>
          new Promise<Response>((resolve) => {
            answer = () => resolve(new Response(late.body, { status: 200 }))
          }),
      ) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch, retries: 0, timeoutMs: 20 })
      await expect(within(adapter.listPolicies(), 2_000)).rejects.toThrow('timed out after 20ms')
      answer?.()
      await vi.waitFor(() => expect(late.cancelled()).toBe(true))
    })

    it('denies at timeoutMs when the engine sets no timeout of its own', async () => {
      const { fetch } = deafBodyFetch()
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, fetch, retries: 0, timeoutMs: 20 })
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
      try {
        const engine = new IamEngine({ adapter, adapterTimeoutMs: 0, cacheTTL: 0 })
        expect(await within(engine.can('user-1', 'read', { attributes: {}, type: 'post' }), 2_000)).toBe(false)
      } finally {
        warn.mockRestore()
      }
    })

    it('frees the half-open slot when the probe gets a body that ignores the signal', async () => {
      let calls = 0
      const fetch = vi.fn(async () => {
        calls++
        if (calls === 1) throw Object.assign(new Error('down'), { code: 'ECONNREFUSED' })
        if (calls === 2) return new Response(deafBody().body, { status: 200 })
        return new Response('[]', { status: 200 })
      }) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        circuitBreakerCooldownMs: 0,
        circuitBreakerThreshold: 1,
        fetch,
        retries: 0,
        timeoutMs: 20,
      })
      await expect(adapter.listPolicies()).rejects.toThrow(/down/)
      // Cooldown 0: the next call is the half-open probe.
      await expect(within(adapter.listPolicies(), 2_000)).rejects.toThrow('timed out after 20ms')
      expect(await within(adapter.listPolicies(), 2_000)).toEqual([])
    })
  })

  // Reading the body inside the attempt made a body cut off after a 2xx look like a request that got no answer, so a
  // write the server had applied was sent again after backoff. A grant sent again after another admin's revoke gave the
  // role back.
  describe('a write the server answered is never sent again', () => {
    const policy = {
      algorithm: 'deny-overrides' as const,
      id: 'p1',
      name: 'p1',
      rules: [],
    }
    const role = { id: 'viewer' as const, name: 'Viewer', permissions: [] }
    const WRITES: Array<[string, (adapter: IamHttpAdapter<A, R, Ro, S>) => Promise<unknown>]> = [
      ['savePolicy', (a) => a.savePolicy(policy)],
      ['deletePolicy', (a) => a.deletePolicy('p1')],
      ['saveRole', (a) => a.saveRole(role)],
      ['deleteRole', (a) => a.deleteRole('viewer')],
      ['assignRole', (a) => a.assignRole('alice', 'viewer')],
      ['revokeRole', (a) => a.revokeRole('alice', 'viewer')],
      ['setSubjectAttributes', (a) => a.setSubjectAttributes('alice', { tier: 'free' })],
    ]

    /** Answers 200 and sends `[`, then cuts the body off as the network does, or leaves it open and deaf to aborts. */
    function answeredFetch(end: 'cut' | 'stall') {
      const fetch = vi.fn(async () => {
        const body = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('['))
            if (end === 'cut') setTimeout(() => controller.error(new TypeError('terminated')), 1)
          },
        })
        return new Response(body, { status: 200 })
      })
      return fetch as unknown as typeof globalThis.fetch & { mock: { calls: unknown[] } }
    }

    describe.each(['cut', 'stall'] as const)('when the body is %s after a 200', (end) => {
      it.each(WRITES)('%s is sent once, and the circuit stays closed', async (_name, write) => {
        const fetch = answeredFetch(end)
        const adapter = new IamHttpAdapter<A, R, Ro, S>({
          ...BASE,
          backoffMs: 1,
          circuitBreakerCooldownMs: 60_000,
          circuitBreakerThreshold: 1,
          fetch,
          retries: 2,
          timeoutMs: 20,
        })
        await expect(write(adapter)).rejects.toThrow(end === 'cut' ? 'terminated' : 'timed out after 20ms')
        expect(fetch).toHaveBeenCalledTimes(1)
        // The server answered the write, so it is not counted as a failure.
        const next = await adapter.listPolicies().then(
          () => undefined,
          (e: unknown) => e,
        )
        expect(hasIamErrorCode(next, 'IAM_HTTP_CIRCUIT_OPEN')).toBe(false)
      })
    })

    it('still retries a read whose body is cut off after a 200', async () => {
      const fetch = answeredFetch('cut')
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, backoffMs: 1, fetch, retries: 2, timeoutMs: 20 })
      await expect(adapter.listPolicies()).rejects.toThrow('terminated')
      expect(fetch).toHaveBeenCalledTimes(3)
    })

    // A 5xx is a status too. A gateway that gave up on the origin answers 502 or 504 after the origin applied the write,
    // and the copy sent after the backoff landed after the revoke an admin sent meanwhile.
    describe.each([500, 502, 503, 504])('when the server answers %i', (status) => {
      it.each(WRITES)('%s is sent once, and rejects with that status', async (_name, write) => {
        const fetch = vi.fn(async () => new Response('{"error":"upstream"}', { status }))
        const adapter = new IamHttpAdapter<A, R, Ro, S>({
          ...BASE,
          backoffMs: 1,
          fetch: fetch as unknown as typeof globalThis.fetch,
          retries: 2,
          timeoutMs: 0,
        })
        const err = await write(adapter).then(
          () => undefined,
          (e: unknown) => e,
        )
        expect(hasIamErrorCode(err, 'IAM_HTTP_RESPONSE_ERROR') && err.meta.status).toBe(status)
        expect(fetch).toHaveBeenCalledTimes(1)
      })
    })

    it('does not give back a grant revoked while its 502 waited for a retry', async () => {
      // The server applies every write, and a gateway in front of it answers the first grant 502.
      const grants = new Set<string>()
      const sent: string[] = []
      const fetch = vi.fn(async (url: string, init?: RequestInit) => {
        sent.push(init?.method ?? 'GET')
        if (init?.method === 'POST') {
          grants.add((JSON.parse(String(init.body)) as { roleId: string }).roleId)
          if (sent.length === 1) return new Response('{"error":"bad gateway"}', { status: 502 })
          return new Response(null, { status: 204 })
        }
        grants.delete(decodeURIComponent(url.slice(url.lastIndexOf('/') + 1)))
        return new Response(null, { status: 204 })
      }) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, backoffMs: 50, fetch, retries: 2, timeoutMs: 0 })
      const grant = adapter.assignRole('alice', 'viewer').then(
        () => 'resolved',
        (e: unknown) => (hasIamErrorCode(e, 'IAM_HTTP_RESPONSE_ERROR') ? e.meta.status : e),
      )
      await new Promise((r) => setTimeout(r, 10))
      await adapter.revokeRole('alice', 'viewer')
      expect(await grant).toBe(502)
      // Long enough for the copy the backoff would have sent.
      await new Promise((r) => setTimeout(r, 150))
      expect({ grants: [...grants], sent }).toEqual({ grants: [], sent: ['POST', 'DELETE'] })
    })

    it('still counts the 5xx against the server, as it did once the retries ran out', async () => {
      const fetch = vi.fn(async () => new Response('', { status: 503 }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        backoffMs: 1,
        circuitBreakerCooldownMs: 60_000,
        circuitBreakerThreshold: 1,
        fetch: fetch as unknown as typeof globalThis.fetch,
        retries: 2,
        timeoutMs: 0,
      })
      await expect(adapter.saveRole(role)).rejects.toThrow('IAM_HTTP_RESPONSE_ERROR')
      expect(await rejectsWithCode(adapter.listPolicies(), 'IAM_HTTP_CIRCUIT_OPEN')).toBe(true)
      expect(fetch).toHaveBeenCalledTimes(1)
    })
  })

  // With no status the adapter cannot tell whether the server got the write: a connection cut after the request went
  // out, or a timeout, may come after the server applied it. Only an error from before the request left shows that the
  // server never saw it.
  describe('a write that got no status is sent again only when it cannot have reached the server', () => {
    const role = { id: 'viewer' as const, name: 'Viewer', permissions: [] }
    const withCode = (code: string): Error => Object.assign(new Error(`connect ${code}`), { code })
    /** What Node's own fetch rejects with: a `TypeError` whose `cause` is the socket's error. */
    const fetchFailed = (cause: unknown): TypeError => Object.assign(new TypeError('fetch failed'), { cause })
    const aborted = (): Error => Object.assign(new Error('This operation was aborted'), { name: 'AbortError' })

    function failingFetch(err: () => unknown): { fetch: typeof globalThis.fetch; count: () => number } {
      let calls = 0
      const fetch = vi.fn(async () => {
        calls++
        throw err()
      })
      return { count: () => calls, fetch: fetch as unknown as typeof globalThis.fetch }
    }

    it.each([
      ['a connection reset', () => withCode('ECONNRESET')],
      ['a socket timeout', () => withCode('ETIMEDOUT')],
      [
        'a socket the server closed',
        () => fetchFailed(Object.assign(new Error('other side closed'), { code: 'UND_ERR_SOCKET' })),
      ],
      ['a network failure that names no cause', () => new TypeError('fetch failed')],
      ['an abort', aborted],
    ])('%s: the write is sent once, and the read is still retried', async (_what, err) => {
      const write = failingFetch(err)
      const writer = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        backoffMs: 1,
        fetch: write.fetch,
        retries: 2,
        timeoutMs: 0,
      })
      await expect(writer.saveRole(role)).rejects.toBeInstanceOf(Error)
      expect(write.count()).toBe(1)
      const read = failingFetch(err)
      const reader = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        backoffMs: 1,
        fetch: read.fetch,
        retries: 2,
        timeoutMs: 0,
      })
      await expect(reader.listRoles()).rejects.toBeInstanceOf(Error)
      expect(read.count()).toBe(3)
    })

    it("the adapter's own timeout: the write is sent once", async () => {
      let calls = 0
      const fetch = vi.fn(
        (_url: string, init?: RequestInit) =>
          new Promise<Response>((_resolve, reject) => {
            calls++
            init?.signal?.addEventListener('abort', () => reject(init.signal?.reason))
          }),
      ) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, backoffMs: 1, fetch, retries: 2, timeoutMs: 20 })
      await expect(adapter.assignRole('alice', 'viewer')).rejects.toThrow('timed out after 20ms')
      expect(calls).toBe(1)
    })

    it.each([
      ['a refused connection', () => withCode('ECONNREFUSED')],
      ['a name that does not resolve', () => withCode('ENOTFOUND')],
      ["fetch's refused connection", () => fetchFailed(withCode('ECONNREFUSED'))],
      [
        "fetch's refused connection on every address of a name",
        () => fetchFailed(Object.assign(new AggregateError([withCode('ECONNREFUSED')]), { code: 'ECONNREFUSED' })),
      ],
      ["fetch's name that does not resolve", () => fetchFailed(withCode('ENOTFOUND'))],
      ["fetch's name that does not resolve for now", () => fetchFailed(withCode('EAI_AGAIN'))],
    ])('%s: the write is sent again, up to the budget', async (_what, err) => {
      const { count, fetch } = failingFetch(err)
      // A write is tried again only within its `timeoutMs`; with `0` it is tried once.
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ ...BASE, backoffMs: 1, fetch, retries: 2, timeoutMs: 5_000 })
      await expect(adapter.revokeRole('alice', 'viewer')).rejects.toBeInstanceOf(Error)
      expect(count()).toBe(3)
    })

    it('a headers function that fails: the write is tried again, since nothing was sent', async () => {
      let asked = 0
      const fetch = vi.fn(async () => new Response(null, { status: 204 })) as unknown as typeof globalThis.fetch
      const headers = async (): Promise<Record<string, string>> => {
        asked++
        if (asked < 3) throw new TypeError('token service unreachable')
        return { authorization: 'Bearer t' }
      }
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        backoffMs: 1,
        fetch,
        headers,
        retries: 2,
        timeoutMs: 5_000,
      })
      await adapter.saveRole(role)
      expect({ asked, sent: (fetch as unknown as { mock: { calls: unknown[] } }).mock.calls.length }).toEqual({
        asked: 3,
        sent: 1,
      })
    })
  })

  // The engine's `adapterTimeoutMs` ends a call through the caller's signal. The adapter treated that abort as transient:
  // it backed off and tried again against the aborted signal, and since the body joined the attempt, it counted a slow
  // body the engine gave up on as the server failing, so a few slow checks opened the circuit.
  describe('a caller that gives up is not retried', () => {
    /** Answers 200 with a body that sends `[` and then nothing, ending only when its signal aborts. */
    const slowBody = (init?: RequestInit): Response => {
      const signal = init?.signal
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('['))
          signal?.addEventListener('abort', () => controller.error(signal.reason))
        },
      })
      return new Response(body, { status: 200 })
    }

    it('stops when the caller gives up while the body is read, and counts the status as the answer', async () => {
      let calls = 0
      const fetch = vi.fn(async (_url: string, init?: RequestInit) => {
        calls++
        return calls === 1 ? slowBody(init) : new Response('[]', { status: 200 })
      }) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        backoffMs: 1,
        circuitBreakerCooldownMs: 60_000,
        circuitBreakerThreshold: 1,
        fetch,
        retries: 2,
        timeoutMs: 60_000,
      })
      const caller = new AbortController()
      const read = adapter.listPolicies({ signal: caller.signal })
      setTimeout(() => caller.abort(), 10)
      await expect(read).rejects.toThrow(/aborted/)
      expect(fetch).toHaveBeenCalledTimes(1)
      expect(await adapter.listPolicies()).toEqual([])
    })

    it('denies at the engine timeout without opening the circuit, as before the body joined the attempt', async () => {
      let policyReads = 0
      const fetch = vi.fn(async (url: string, init?: RequestInit) => {
        if (url.endsWith('/attributes')) return new Response('{}', { status: 200 })
        if (!url.endsWith('/policies')) return new Response('[]', { status: 200 })
        policyReads++
        return policyReads === 1 ? slowBody(init) : new Response('[]', { status: 200 })
      }) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        backoffMs: 0,
        circuitBreakerCooldownMs: 60_000,
        circuitBreakerThreshold: 1,
        fetch,
        retries: 2,
        timeoutMs: 60_000,
      })
      const engine = new IamEngine({ adapter, adapterTimeoutMs: 30, cacheTTL: 0 })
      expect(await engine.can('user-1', 'read', { attributes: {}, type: 'post' })).toBe(false)
      // The engine answers at its timeout; give the adapter's own call the time to finish behind it.
      await new Promise((r) => setTimeout(r, 50))
      expect(policyReads).toBe(1)
      expect(await adapter.listPolicies()).toEqual([])
    })

    it('stops when the caller gives up before the status, and counts one failure, as it did', async () => {
      const fetch = vi.fn(
        (_url: string, init?: RequestInit) =>
          new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => reject(init.signal?.reason))
          }),
      ) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        backoffMs: 1,
        circuitBreakerCooldownMs: 60_000,
        circuitBreakerThreshold: 1,
        fetch,
        retries: 2,
        timeoutMs: 60_000,
      })
      const caller = new AbortController()
      const read = adapter.listPolicies({ signal: caller.signal })
      setTimeout(() => caller.abort(), 10)
      await expect(read).rejects.toThrow(/aborted/)
      expect(fetch).toHaveBeenCalledTimes(1)
      // No status came back, so the server did not answer in time.
      expect(await rejectsWithCode(adapter.listPolicies(), 'IAM_HTTP_CIRCUIT_OPEN')).toBe(true)
    })
  })

  // SECURITY: Node's fetch refuses a header value with a line break inside it and quotes the value whole in its
  // TypeError, which reached healthCheck().lastError and onError: a wrapped Basic credential on an open /healthz.
  describe('a header value with a line break or NUL inside it', () => {
    const SECRET = 'aWFtLXNlcnZpY2UtYWNjb3VudDpQdy05ZDJm'
    const values: Array<[string, string]> = [
      ['a wrapped base64 value', `Basic ${SECRET.slice(0, 20)}\n${SECRET.slice(20)}`],
      ['two tokens on two lines', `Bearer ${SECRET}\nsvc_old_BBBB`],
      ['a CR inside', `Bearer ${SECRET}\rXYZ`],
      ['a NUL inside', `Bearer ${SECRET}\u0000`],
      ['a zero-width space pasted with it', `Bearer ${SECRET}\u200b`],
      ['an ellipsis', `Bearer ${SECRET}\u2026`],
      ['U+0001 inside', `Bearer ${SECRET}\u0001x`],
      ['a DEL inside', `Bearer ${SECRET}\u007fx`],
    ]

    it.each(values)('refuses %s, naming the header and not its value, before anything is sent', async (_l, value) => {
      const fetch = vi.fn(async () => new Response('[]', { status: 200 }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        fetch: fetch as unknown as typeof globalThis.fetch,
        headers: () => ({ Authorization: value }),
        retries: 0,
      })
      const err: unknown = await adapter.listRoles().then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_HTTP_OPTION_INVALID')).toBe(true)
      expect(err).toMatchObject({ meta: { field: 'headers.Authorization' } })
      expect(JSON.stringify(err)).not.toContain(SECRET.slice(0, 12))
      expect(String((err as Error).message)).not.toContain(SECRET.slice(0, 12))
      expect(fetch).not.toHaveBeenCalled()
    })

    it.each(values)('keeps %s out of healthCheck().lastError', async (_l, value) => {
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        // As Node's own fetch does: it builds a Headers, which refuses such a value and quotes it in the TypeError.
        fetch: (async (_url: string, init: RequestInit) => {
          new Headers(init.headers)
          return new Response('[]', { status: 200 })
        }) as unknown as typeof globalThis.fetch,
        headers: async () => ({ Authorization: value }),
        retries: 0,
      })
      const engine = new IamEngine({ adapter, mode: 'production' })
      const health = await engine.healthCheck()
      expect(health.ok).toBe(false)
      expect(JSON.stringify(health)).not.toContain(SECRET.slice(0, 12))
    })

    it('refuses such a value in static headers at construction', () => {
      expect(
        () => new IamHttpAdapter<A, R, Ro, S>({ ...BASE, headers: { Authorization: `Bearer ${SECRET}\nnext` } }),
      ).toThrow(expect.objectContaining({ code: 'IAM_HTTP_OPTION_INVALID' }))
    })

    it.each([
      ['a space', 'X Token'],
      ['a colon', 'Authorization:'],
      ['a line break', 'X-Token\nInjected'],
      ['nothing', ''],
    ])('refuses a header name with %s, without naming it', async (_l, name) => {
      const fetch = vi.fn(async () => new Response('[]', { status: 200 }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        fetch: fetch as unknown as typeof globalThis.fetch,
        headers: () => ({ [name]: `Bearer ${SECRET}` }),
        retries: 0,
      })
      const err: unknown = await adapter.listRoles().then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_HTTP_OPTION_INVALID')).toBe(true)
      expect(err).toMatchObject({ meta: { field: 'headers' } })
      expect(fetch).not.toHaveBeenCalled()
    })

    // A fetch may refuse a value for a reason the check above does not know, and quote it.
    it('refuses a fetch error that quotes a header value, with the value taken out of its cause', async () => {
      const token = `Bearer ${SECRET}`
      const quoting = vi.fn(async (_url: string, init: RequestInit) => {
        const sent = (init.headers as Record<string, string>).Authorization
        throw new TypeError(`Headers.append: "${sent}" is an invalid header value.`, {
          cause: new Error(`while sending ${SECRET}`),
        })
      })
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        fetch: quoting as unknown as typeof globalThis.fetch,
        headers: { Authorization: token },
        retries: 2,
        backoffMs: 0,
      })
      const err: unknown = await adapter.listRoles().then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_HTTP_OPTION_INVALID')).toBe(true)
      expect(err).toMatchObject({ meta: { field: 'headers' } })
      const cause = (err as Error).cause as Error
      expect(cause.message).toBe('Headers.append: "***" is an invalid header value.')
      expect(String((cause.cause as Error).message)).toBe('while sending ***')
      for (const text of [JSON.stringify(err), String((err as Error).message), String((err as Error).stack)]) {
        expect(text).not.toContain(SECRET.slice(0, 12))
      }
      // The retry rules read the error as fetch threw it, so a read is tried again as before.
      expect(quoting).toHaveBeenCalledTimes(3)
    })

    /** Whether `secret` is anywhere in `value`: its fields of any kind, a getter's answer, a Map, a Set, a Headers. */
    const holds = (value: unknown, secret: string, seen = new Set<unknown>()): boolean => {
      if (typeof value === 'string') return value.includes(secret)
      if ((typeof value !== 'object' && typeof value !== 'function') || value === null || seen.has(value)) return false
      seen.add(value)
      if (value instanceof Map || value instanceof Headers) {
        for (const [k, v] of value as Iterable<[unknown, unknown]>)
          if (holds(k, secret, seen) || holds(v, secret, seen)) return true
      }
      if (value instanceof Set) for (const v of value) if (holds(v, secret, seen)) return true
      for (const key of [...Reflect.ownKeys(value), 'name', 'message', 'stack', 'code', 'cause']) {
        let got: unknown
        try {
          got = Reflect.get(value, key)
        } catch {
          continue
        }
        if (holds(got, secret, seen)) return true
      }
      return false
    }

    const nested = (depth: number, inner: unknown): unknown => {
      let at: unknown = inner
      for (let i = 0; i < depth; i++) at = { cause: at }
      return at
    }
    it.each<[string, (token: string) => unknown]>([
      ['nested past the depth the copy walks', (token) => new Error('fetch failed', { cause: nested(12, token) })],
      ['inside a Map', (token) => new Error('fetch failed', { cause: new Map([['authorization', token]]) })],
      [
        'inside a Headers object',
        (token) => new Error('fetch failed', { cause: { headers: new Headers({ authorization: token }) } }),
      ],
      ['in its code', (token) => Object.assign(new Error('fetch failed'), { code: token })],
      ['in its name', (token) => Object.assign(new Error('fetch failed'), { name: token })],
      [
        'behind a getter that throws',
        (token) =>
          Object.defineProperty(new Error(`fetch failed for ${token}`), 'detail', {
            enumerable: true,
            get() {
              throw new Error('no')
            },
          }),
      ],
    ])('keeps a header value out of a fetch error that holds it %s', async (_l, make) => {
      const token = `Bearer ${SECRET}`
      const thrown = make(token)
      expect(holds(thrown, SECRET)).toBe(true)
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        fetch: (async () => {
          throw thrown
        }) as unknown as typeof globalThis.fetch,
        headers: { Authorization: token },
        retries: 0,
      })
      const err: unknown = await adapter.listRoles().then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(err).not.toBe(thrown)
      expect(holds(err, SECRET)).toBe(false)
      const engine = new IamEngine({ adapter, mode: 'production' })
      expect(holds(await engine.healthCheck(), SECRET)).toBe(false)
    })

    it('CONTROL: hands on a fetch error that quotes no header value as it was', async () => {
      const refused = Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } })
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        fetch: (async () => {
          throw refused
        }) as unknown as typeof globalThis.fetch,
        headers: { Authorization: `Bearer ${SECRET}` },
        retries: 0,
      })
      await expect(adapter.listRoles()).rejects.toBe(refused)
    })

    // A token read from a file keeps its newline; fetch takes the space and line breaks at either end off.
    it.each([
      ['a trailing LF', `Bearer ${SECRET}\n`],
      ['a trailing CRLF', `Bearer ${SECRET}\r\n`],
      ['a leading space', ` Bearer ${SECRET}`],
    ])('CONTROL: still sends a value with %s', async (_l, value) => {
      const fetch = vi.fn(async () => new Response('[]', { status: 200 }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        fetch: fetch as unknown as typeof globalThis.fetch,
        headers: { Authorization: value },
      })
      await expect(adapter.listRoles()).resolves.toEqual([])
      expect(fetch).toHaveBeenCalledTimes(1)
    })
  })

  // The breaker timed its cooldown on the wall clock: a clock stepped back kept it open, every check denied, and one
  // stepped forward half-opened it early.
  describe('circuit breaker cooldown on a stepped clock', () => {
    const opened = async (cooldownMs: number) => {
      let calls = 0
      const fetch = vi.fn(async () => {
        calls++
        if (calls === 1) throw Object.assign(new Error('down'), { code: 'ECONNREFUSED' })
        return Response.json([])
      }) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        circuitBreakerCooldownMs: cooldownMs,
        circuitBreakerThreshold: 1,
        fetch,
        retries: 0,
      })
      await expect(adapter.listPolicies()).rejects.toThrow(/down/)
      return adapter
    }

    it('half-opens after the cooldown though the wall clock stepped back an hour', async () => {
      const adapter = await opened(30)
      const now = Date.now()
      const clock = vi.spyOn(Date, 'now').mockReturnValue(now - 3_600_000)
      try {
        await new Promise((r) => setTimeout(r, 40))
        expect(await adapter.listPolicies()).toEqual([])
      } finally {
        clock.mockRestore()
      }
    })

    it('stays open for the cooldown though the wall clock stepped forward an hour', async () => {
      const adapter = await opened(30_000)
      const now = Date.now()
      const clock = vi.spyOn(Date, 'now').mockReturnValue(now + 3_600_000)
      try {
        expect(await rejectsWithCode(adapter.listPolicies(), 'IAM_HTTP_CIRCUIT_OPEN')).toBe(true)
      } finally {
        clock.mockRestore()
      }
    })
  })

  describe('circuit breaker half-open', () => {
    it('rejects a concurrent caller while the half-open probe is in flight', async () => {
      let release: (() => void) | undefined
      let calls = 0
      const fetch = vi.fn(async () => {
        calls++
        if (calls === 1) throw Object.assign(new Error('down'), { code: 'ECONNREFUSED' })
        await new Promise<void>((r) => {
          release = r
        })
        return { json: async () => [], ok: true, status: 200, text: async () => '[]' } as unknown as Response
      }) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        circuitBreakerCooldownMs: 0,
        circuitBreakerThreshold: 1,
        fetch,
        retries: 0,
        timeoutMs: 0,
      })
      await expect(adapter.listPolicies()).rejects.toThrow(/down/)
      // Cooldown 0 -> immediately half-open. First caller takes the probe slot.
      const probe = adapter.listPolicies()
      expect(await rejectsWithCode(adapter.listPolicies(), 'IAM_HTTP_CIRCUIT_OPEN')).toBe(true)
      release?.()
      expect(await probe).toEqual([])
    })

    // The probe waited on `headers()` before its timeout and the caller's signal were set up, so a token source that
    // never answered kept the slot taken, and every check was refused as half-open-busy long after the server was back.
    it('ends a probe whose headers() never settles at timeoutMs, and frees the slot for the next probe', async () => {
      let headerCalls = 0
      let fetches = 0
      const fetch = vi.fn(async () => {
        fetches++
        if (fetches === 1) throw Object.assign(new Error('down'), { code: 'ECONNREFUSED' })
        return { json: async () => [], ok: true, status: 200, text: async () => '[]' } as unknown as Response
      }) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        circuitBreakerCooldownMs: 0,
        circuitBreakerThreshold: 1,
        fetch,
        headers: () => {
          headerCalls++
          // The probe's token fetch hangs; every other call answers at once.
          return headerCalls === 2 ? new Promise<Record<string, string>>(() => {}) : {}
        },
        retries: 0,
        timeoutMs: 30,
      })
      await expect(adapter.listPolicies()).rejects.toThrow(/down/)
      await expect(adapter.listPolicies()).rejects.toThrow('timed out after 30ms')
      expect(fetches).toBe(1)
      // The slot is free again: the next call is the next probe, and the server answers it.
      expect(await adapter.listPolicies()).toEqual([])
    })

    it('ends a call at once when the caller gives up while headers() is pending, and sends nothing', async () => {
      let fetches = 0
      const fetch = vi.fn(async () => {
        fetches++
        return { json: async () => [], ok: true, status: 200, text: async () => '[]' } as unknown as Response
      }) as unknown as typeof globalThis.fetch
      let answerHeaders: ((h: Record<string, string>) => void) | undefined
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        fetch,
        headers: () =>
          new Promise<Record<string, string>>((resolve) => {
            answerHeaders = resolve
          }),
        retries: 0,
        timeoutMs: 60_000,
      })
      const caller = new AbortController()
      const read = adapter.listPolicies({ signal: caller.signal })
      caller.abort(new Error('the engine gave up'))
      await expect(read).rejects.toThrow('the engine gave up')
      // The token arrives later: the request it was for is not sent.
      answerHeaders?.({})
      await new Promise((r) => setTimeout(r, 5))
      expect(fetches).toBe(0)
    })

    it('refuses a call whose signal had aborted before it started, without asking headers()', async () => {
      let headerCalls = 0
      const fetch = vi.fn(async () => jsonOk()) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        ...BASE,
        fetch,
        headers: () => {
          headerCalls++
          return {}
        },
        retries: 0,
      })
      await expect(adapter.listPolicies({ signal: AbortSignal.abort(new Error('gone')) })).rejects.toThrow('gone')
      expect(headerCalls).toBe(0)
      expect(fetch).not.toHaveBeenCalled()
    })
  })
})

function jsonOk(): Response {
  return { json: async () => [], ok: true, status: 200, text: async () => '[]' } as unknown as Response
}
