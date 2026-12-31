import { IncomingMessage, ServerResponse } from 'node:http'
import { PassThrough } from 'node:stream'
import express, { type RequestHandler } from 'express'
import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine'
import { iamGuard } from '../index'

// `express-async-errors` puts a wrapper of each handler in the route's stack, and `express-promise-router` registers a
// wrapper in its place. Both keep the handler's name, which Express copies onto the layer. The guard looked for itself
// by identity in `req.route.stack`, found only the wrapper, took the route for a stale one and refused every request.

type ExpressApp = (req: IncomingMessage, res: ServerResponse) => void

/** Runs a GET of `url` through a real Express app, as Node hands a request over, with no port. */
function throughExpress(app: ExpressApp, url: string): Promise<number> {
  const socket = new PassThrough()
  socket.resume()
  const req = new IncomingMessage(socket as never)
  req.method = 'GET'
  req.url = url
  req.headers = { host: 'localhost' }
  req.push(null)
  const res = new ServerResponse(req)
  res.assignSocket(socket as never)
  return new Promise((resolve, reject) => {
    res.on('finish', () => resolve(res.statusCode))
    res.on('error', reject)
    app(req, res)
  })
}

/** An engine that lets `u` read every post but `secret`. */
function makeEngine() {
  const adapter = new IamMemoryAdapter({
    assignments: { u: ['reader'] },
    policies: [
      {
        algorithm: 'deny-overrides',
        id: 'posts',
        name: 'posts',
        rules: [
          {
            actions: ['read'],
            conditions: { all: [{ field: 'resource.id', operator: 'eq', value: 'secret' }] },
            effect: 'deny',
            id: 'no-secret',
            priority: 10,
            resources: ['post'],
          },
          {
            actions: ['read'],
            conditions: { all: [{ field: 'action', operator: 'eq', value: 'read' }] },
            effect: 'allow',
            id: 'read',
            priority: 1,
            resources: ['post'],
          },
        ],
      },
    ],
    roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'post' }] }],
  })
  return new IamEngine({ adapter, cacheTTL: 0 })
}

const ok: RequestHandler = (_req, res) => {
  res.json({ ok: true })
}

/** What `express-async-errors` does: every layer of every route holds a wrapper, under the name Express read first. */
function wrapLikeAsyncErrors(app: express.Express): void {
  const stack: { route?: { stack: { handle: (...args: unknown[]) => unknown }[] } }[] = Reflect.get(
    Reflect.get(app, 'router') as object,
    'stack',
  )
  for (const layer of stack) {
    for (const inner of layer.route?.stack ?? []) {
      const fn = inner.handle
      inner.handle = function wrapped(this: unknown, ...args: unknown[]) {
        return fn.apply(this, args)
      }
    }
  }
}

/** What `express-promise-router` does: it registers a wrapper that carries the handler's name. */
function wrapLikePromiseRouter(handler: RequestHandler): RequestHandler {
  const named = {
    [handler.name]: (...args: Parameters<RequestHandler>) => handler(...args),
  }
  return named[handler.name] as RequestHandler
}

describe('an Express guard a library wrapped still reads the id of its route', () => {
  it.each([
    ['plain', '/posts/hello', 200],
    ['plain', '/posts/secret', 403],
    ['express-async-errors', '/posts/hello', 200],
    ['express-async-errors', '/posts/secret', 403],
    ['express-promise-router', '/posts/hello', 200],
    ['express-promise-router', '/posts/secret', 403],
  ])('%s: GET %s answers %i', async (mode, url, status) => {
    const guard = iamGuard(makeEngine(), 'read', 'post', { getUserId: () => 'u' })
    const app = express()
    app.get('/posts/:id', mode === 'express-promise-router' ? wrapLikePromiseRouter(guard) : guard, ok)
    if (mode === 'express-async-errors') wrapLikeAsyncErrors(app)
    expect(await throughExpress(app, url)).toBe(status)
  })

  // SECURITY: a function of the app's own that calls the guard is not the guard, as the docs say, so the guard cannot
  // tell its route from one Express left set before it, and the request is refused.
  it('control: a function of the app’s own that calls the guard is still refused', async () => {
    const guard = iamGuard(makeEngine(), 'read', 'post', { getUserId: () => 'u' })
    const app = express()
    app.get('/posts/:id', (req, res, next) => guard(req, res, next), ok)
    expect(await throughExpress(app, '/posts/hello')).toBe(500)
  })

  // SECURITY: each guard has a name of its own, so a route that holds another guard is not taken for this one's.
  it('control: a guard on a route that holds only another guard is still refused', async () => {
    const first = iamGuard(makeEngine(), 'read', 'post', { getUserId: () => 'u' })
    const second = iamGuard(makeEngine(), 'read', 'post', { getUserId: () => 'u' })
    expect(first.name).not.toBe(second.name)
    const app = express()
    app.all('/{*any}', first, (_req, _res, next) => next())
    app.use(second)
    app.use(ok)
    expect(await throughExpress(app, '/posts/hello')).toBe(500)
  })
})
