import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

// Cloudflare Workers refuses, while a Worker's top level runs, to make an AbortController, set a timer or draw random
// values: "Disallowed operation called within global scope". A Worker that only imported the engine did not start,
// since a module made an AbortController at load, and one that built the Redis invalidator at its top level did not
// start either, since it drew its id there. This file runs the package's modules under those rules, then serves a
// request with them lifted. A real workerd run is in the fix's scratch notes; workerd is not a dependency here.

/** `true` while the emulated Worker top level runs. */
const scope = { global: false }

const refuse = (what: string): never => {
  throw new Error(`Disallowed operation called within global scope (${what}), as workerd refuses it`)
}

vi.mock('node:crypto', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:crypto')>()
  const randomBytes = ((...args: Parameters<typeof real.randomBytes>) => {
    if (scope.global) refuse('randomBytes')
    return real.randomBytes(...args)
  }) as typeof real.randomBytes
  return { ...real, default: { ...real, randomBytes }, randomBytes }
})

const real = {
  AbortController: globalThis.AbortController,
  crypto: globalThis.crypto,
  setInterval: globalThis.setInterval,
  setTimeout: globalThis.setTimeout,
}

beforeAll(() => {
  class GuardedAbortController extends real.AbortController {
    constructor() {
      if (scope.global) refuse('new AbortController()')
      super()
    }
  }
  vi.stubGlobal('AbortController', GuardedAbortController)
  vi.stubGlobal('setTimeout', ((...args: Parameters<typeof setTimeout>) => {
    if (scope.global) refuse('setTimeout')
    return real.setTimeout(...args)
  }) as typeof setTimeout)
  vi.stubGlobal('setInterval', ((...args: Parameters<typeof setInterval>) => {
    if (scope.global) refuse('setInterval')
    return real.setInterval(...args)
  }) as typeof setInterval)
  vi.stubGlobal('crypto', {
    getRandomValues: ((array: Parameters<Crypto['getRandomValues']>[0]) => {
      if (scope.global) refuse('crypto.getRandomValues')
      return real.crypto.getRandomValues(array)
    }) as Crypto['getRandomValues'],
    randomUUID: (): string => {
      if (scope.global) refuse('crypto.randomUUID')
      return real.crypto.randomUUID()
    },
    subtle: real.crypto.subtle,
  })
})

afterAll(() => {
  vi.unstubAllGlobals()
})

/** Runs `build` as a Worker's top level, with what workerd refuses there refused. */
async function atTopLevel<T>(build: () => Promise<T>): Promise<T> {
  vi.resetModules()
  scope.global = true
  try {
    return await build()
  } finally {
    scope.global = false
  }
}

const POST = { attributes: {}, type: 'post' as const }

describe('a Worker that builds the engine and the Redis invalidator at its top level', () => {
  it('starts, and serves a check and a revoke in a request', async () => {
    const published: string[] = []
    const built = await atTopLevel(async () => {
      const { IamEngine } = await import('../core/engine')
      const { IamMemoryAdapter } = await import('../adapters/memory')
      const { createIamRedisInvalidator } = await import('../invalidators/redis')
      const invalidator = createIamRedisInvalidator({
        client: {
          publish: (_channel, message) => void published.push(message),
          subscribe: () => undefined,
        },
        secret: 'a-secret-for-the-test',
      })
      const adapter = new IamMemoryAdapter({
        assignments: { alice: ['viewer'] },
        roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
      })
      return new IamEngine({ adapter, invalidator })
    })

    expect(await built.can('alice', 'read', POST)).toBe(true)
    await built.admin.revokeRole('alice', 'viewer')
    expect(await built.can('alice', 'read', POST)).toBe(false)
    expect(published).toHaveLength(1)
  })

  it('starts with an HTTP adapter and an adapter timeout, and reads through it in a request', async () => {
    const built = await atTopLevel(async () => {
      const { IamEngine } = await import('../core/engine')
      const { IamHttpAdapter } = await import('../adapters/http')
      const fetch = (async (input: string) => {
        const { pathname } = new URL(input)
        const body =
          pathname === '/roles'
            ? [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }]
            : pathname === '/subjects/alice/roles'
              ? ['viewer']
              : pathname === '/subjects/alice/attributes'
                ? {}
                : []
        return new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } })
      }) as typeof globalThis.fetch
      const adapter = new IamHttpAdapter({
        allowedHosts: ['iam.example.com'],
        baseUrl: 'https://iam.example.com',
        fetch,
      })
      return new IamEngine({ adapter, adapterTimeoutMs: 1_000 })
    })

    expect(await built.can('alice', 'read', POST)).toBe(true)
  })

  it('refuses at the top level what workerd refuses, so the emulation is live', async () => {
    await expect(atTopLevel(async () => new AbortController())).rejects.toThrow('within global scope')
    await expect(atTopLevel(async () => globalThis.crypto.randomUUID())).rejects.toThrow('within global scope')
    const { randomBytes } = await import('node:crypto')
    await expect(atTopLevel(async () => randomBytes(4))).rejects.toThrow('within global scope')
  })
})
