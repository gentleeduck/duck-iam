import { IncomingMessage, ServerResponse } from 'node:http'
import { PassThrough } from 'node:stream'
import express, { type RequestHandler } from 'express'
import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine'
import { iamTemplateParamsHeld } from '../../../shared/resource-id'
import { iamGuard } from '../index'

// Express 5 names a route parameter as JavaScript names an identifier, so `/informes/:año/:id` sets `params.año`. The
// guard read names in ASCII only, so it looked for `params.a`, took the route for one an earlier route left behind and
// refused every request on it. Express 4 still names it `a`, so either name is the route's.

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

/** An engine that lets `u` read every report but `secret`. */
function makeEngine() {
  const adapter = new IamMemoryAdapter({
    assignments: { u: ['reader'] },
    policies: [
      {
        algorithm: 'deny-overrides',
        id: 'reports',
        name: 'reports',
        rules: [
          {
            actions: ['read'],
            conditions: { all: [{ field: 'resource.id', operator: 'eq', value: 'secret' }] },
            effect: 'deny',
            id: 'no-secret',
            priority: 10,
            resources: ['report'],
          },
          {
            actions: ['read'],
            conditions: { all: [{ field: 'action', operator: 'eq', value: 'read' }] },
            effect: 'allow',
            id: 'read',
            priority: 1,
            resources: ['report'],
          },
        ],
      },
    ],
    roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'report' }] }],
  })
  return new IamEngine({ adapter, cacheTTL: 0 })
}

const ok: RequestHandler = (_req, res) => {
  res.json({ ok: true })
}

describe('a route parameter named beyond ASCII', () => {
  it.each([
    ['a parameter', '/informes/:año/:id', { año: '2024', id: '42' }],
    ['a parameter in another script', '/報告/:年/:id', { id: '42', 年: '2024' }],
    ['a wildcard', '/archivos/*ruta', { ruta: ['a', 'b.txt'] }],
    ['a named group', /^\/informes\/(?<año>\d+)$/, { año: '2024' }],
  ])('%s is read whole, so its route is the one running', (_label, template, params) => {
    expect(iamTemplateParamsHeld(template, params)).toBe(true)
  })

  it.each([
    ['/informes/2024/42', 200],
    ['/informes/2024/secret', 403],
  ])('the Express 5 guard on /informes/:año/:id answers GET %s with %i', async (url, status) => {
    const app = express()
    app.get('/informes/:año/:id', iamGuard(makeEngine(), 'read', 'report', { getUserId: () => 'u' }), ok)
    expect(await throughExpress(app, url)).toBe(status)
  })

  // Express 4 names a parameter with `\w+`, so the same route sets `params.a` there, and `:年` is no parameter at all.
  it('on a route Express 4 built, the names Express 4 sets are read', () => {
    expect(iamTemplateParamsHeld('/informes/:año/:id', { a: '2024', id: '42' }, true)).toBe(true)
    expect(iamTemplateParamsHeld('/報告/:年/:id', { id: '42' }, true)).toBe(true)
  })

  // SECURITY: each version's own names only. Read as Express 4 on Express 5, a route left set by an earlier one would
  // pass with a parameter Express 5 never set, `:年` above all, which Express 4 reads as text.
  it('control: a parameter that is not in params, as the version running names it, is still missing', () => {
    expect(iamTemplateParamsHeld('/informes/:año/:id', { id: '42' })).toBe(false)
    expect(iamTemplateParamsHeld('/informes/:año/:id', { a: '2024', id: '42' })).toBe(false)
    expect(iamTemplateParamsHeld('/報告/:年/:id', { id: '42' })).toBe(false)
    expect(iamTemplateParamsHeld('/informes/:año/:id', { b: '2024', id: '42' }, true)).toBe(false)
    expect(iamTemplateParamsHeld('/informes/:año/:id', { año: '2024', id: '42' }, true)).toBe(false)
  })

  // SECURITY: Express leaves `req.route` set by a route that called `next`, so a guard also mounted with `app.use`
  // sees `/files/:年` with the mount's params. That route is not the one running, so the mount refuses.
  it('control: on Express 5, a guard mounted below a route that named `:年` refuses', async () => {
    const app = express()
    const guard = iamGuard(makeEngine(), 'read', 'report', { getUserId: () => 'u' })
    let reached = false
    app.get('/files/:年', guard, (_req, _res, next) => next())
    app.use('/files', guard, (_req, res) => {
      reached = true
      res.json({ ok: true })
    })
    expect(await throughExpress(app, '/files/x')).not.toBe(200)
    expect(reached).toBe(false)
  })
})
