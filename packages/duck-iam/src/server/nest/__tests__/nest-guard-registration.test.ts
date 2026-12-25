import { type CanActivate, Controller, Delete, Get, Module } from '@nestjs/common'
import { APP_GUARD, NestFactory } from '@nestjs/core'
import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine/engine'
import { hasIamErrorCode } from '../../../core/errors'
import { IamAuthorize, iamNestAccessGuard, type NestRequest } from '../index'

// SECURITY: Nest keeps a guard only when it has a `name` or a `canActivate`, and drops any other without a word. The
// guard body `iamNestAccessGuard` returns is an anonymous function, so registered as it is, through `APP_GUARD` with
// `useFactory` or `useValue`, or `app.useGlobalGuards`, it was dropped and every `@IamAuthorize` route ran unchecked.

/** Applies method decorators as TypeScript does, last listed first. */
function decorate(target: { prototype: object }, key: string, ...decorators: MethodDecorator[]): void {
  let descriptor = Object.getOwnPropertyDescriptor(target.prototype, key) as PropertyDescriptor
  for (const decorator of [...decorators].reverse()) {
    descriptor = (decorator(target.prototype, key, descriptor) as PropertyDescriptor | undefined) ?? descriptor
  }
  Object.defineProperty(target.prototype, key, descriptor)
}

/** `alice` may read posts, and nothing else. */
function makeEngine(): IamEngine<string, string, string, string> {
  const adapter = new IamMemoryAdapter<string, string, string, string>({
    assignments: { alice: ['reader'] },
    roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'posts' }] }],
  })
  return new IamEngine<string, string, string, string>({ adapter, cacheTTL: 0 })
}

/** The caller, from a header, so a test can send no one. */
const getUserId = (req: NestRequest) => {
  const user = req.headers?.['x-user']
  return typeof user === 'string' ? user : null
}

interface IOutcome {
  status: number
  ran: string[]
  checks: number
}

/** Boots a real Nest app on 127.0.0.1 with the guard wired by `wire`, and sends each request. */
async function serve(
  wire: (engine: IamEngine<string, string, string, string>) => { providers?: unknown[]; global?: CanActivate },
  requests: { method: string; path: string; user?: string }[],
): Promise<IOutcome[]> {
  const engine = makeEngine()
  const can = vi.spyOn(engine, 'can')
  const ran: string[] = []
  class Posts {
    show() {
      ran.push('show')
      return { read: true }
    }
    remove() {
      ran.push('remove')
      return { removed: true }
    }
  }
  decorate(Posts, 'show', Get(':id'), IamAuthorize())
  decorate(Posts, 'remove', Delete(':id'), IamAuthorize())
  Controller('posts')(Posts)
  const wiring = wire(engine)
  class AppModule {}
  Module({ controllers: [Posts], providers: (wiring.providers ?? []) as never })(AppModule)
  const app = await NestFactory.create(AppModule, { logger: false })
  if (wiring.global) app.useGlobalGuards(wiring.global)
  await app.listen(0, '127.0.0.1')
  const out: IOutcome[] = []
  try {
    const base = (await app.getUrl()).replace('[::1]', '127.0.0.1')
    for (const r of requests) {
      ran.length = 0
      can.mockClear()
      const headers: Record<string, string> = r.user ? { 'x-user': r.user } : {}
      const status = (await fetch(`${base}${r.path}`, { headers, method: r.method })).status
      out.push({ checks: can.mock.calls.length, ran: [...ran], status })
    }
  } finally {
    await app.close()
  }
  return out
}

const DELETE_AS_ALICE = { method: 'DELETE', path: '/posts/1', user: 'alice' }
const GET_AS_NOBODY = { method: 'GET', path: '/posts/1' }
const GET_AS_ALICE = { method: 'GET', path: '/posts/1', user: 'alice' }

describe('the Nest guard body registered as it is still checks every route', () => {
  it('APP_GUARD with useFactory', async () => {
    const out = await serve(
      (engine) => ({
        providers: [{ provide: APP_GUARD, useFactory: () => iamNestAccessGuard(engine, { getUserId }) }],
      }),
      [DELETE_AS_ALICE, GET_AS_ALICE],
    )
    expect(out).toEqual([
      { checks: 1, ran: [], status: 403 },
      { checks: 1, ran: ['show'], status: 200 },
    ])
  })

  it('APP_GUARD with useValue', async () => {
    const out = await serve(
      (engine) => ({ providers: [{ provide: APP_GUARD, useValue: iamNestAccessGuard(engine, { getUserId }) }] }),
      [GET_AS_NOBODY, DELETE_AS_ALICE],
    )
    expect(out).toEqual([
      { checks: 0, ran: [], status: 401 },
      { checks: 1, ran: [], status: 403 },
    ])
  })

  it('app.useGlobalGuards', async () => {
    const out = await serve((engine) => ({ global: iamNestAccessGuard(engine, { getUserId }) }), [DELETE_AS_ALICE])
    expect(out).toEqual([{ checks: 1, ran: [], status: 403 }])
  })

  it('control: the documented { canActivate } wrapper', async () => {
    const out = await serve(
      (engine) => ({
        providers: [{ provide: APP_GUARD, useValue: { canActivate: iamNestAccessGuard(engine, { getUserId }) } }],
      }),
      [DELETE_AS_ALICE, GET_AS_ALICE],
    )
    expect(out).toEqual([
      { checks: 1, ran: [], status: 403 },
      { checks: 1, ran: ['show'], status: 200 },
    ])
  })

  it('a class that names the factory itself as canActivate fails closed, with a 500', async () => {
    // `canActivate = iamNestAccessGuard`, not called: Nest hands the factory the request's context as its engine.
    class Uncalled {
      canActivate = iamNestAccessGuard as never
    }
    const out = await serve(() => ({ providers: [{ provide: APP_GUARD, useClass: Uncalled }] }), [DELETE_AS_ALICE])
    expect(out).toEqual([{ checks: 0, ran: [], status: 500 }])
  })
})

describe('iamNestAccessGuard refuses at setup what is not an engine', () => {
  it.each([
    ['nothing', undefined],
    ['null', null],
    ['an object with no can method', {}],
    ['an execution context', { getHandler: () => undefined, switchToHttp: () => ({}) }],
  ])('throws for %s, naming the argument', (_label, engine) => {
    let thrown: unknown
    try {
      iamNestAccessGuard(engine as never)
    } catch (err) {
      thrown = err
    }
    expect(hasIamErrorCode(thrown, 'IAM_SERVER_OPTION_INVALID')).toBe(true)
    expect((thrown as { meta?: unknown }).meta).toEqual({
      detail: expect.stringContaining('expected an IamEngine'),
      fn: 'iamNestAccessGuard',
      framework: 'nest',
      option: 'engine',
      reason: 'not-an-engine',
    })
  })

  it('control: an engine builds a guard that Nest can call as canActivate', () => {
    const guard = iamNestAccessGuard(makeEngine())
    // NOTE: a type check as well: the guard is a `CanActivate`, so `useGlobalGuards` and `APP_GUARD` take it.
    const typed: CanActivate = guard
    expect(typeof typed.canActivate).toBe('function')
    expect(guard.canActivate).toBe(guard)
  })
})
