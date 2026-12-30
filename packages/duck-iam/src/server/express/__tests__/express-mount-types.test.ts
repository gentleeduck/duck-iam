import { IncomingMessage, ServerResponse } from 'node:http'
import { PassThrough } from 'node:stream'
import express, { type NextFunction, type Request, type RequestHandler, type Response, Router } from 'express'
import { describe, expect, expectTypeOf, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine'
import { type IamExpress, iamAccessMiddleware, iamAdminRouter, iamGuard, type Middleware, type Req } from '../index'

// Most of this file is the type check, which `check-types` runs: every gate and the admin router are mounted on a
// real `express()` app and `express.Router()` as a reader writes it, with no cast. The runtime half shows Express
// takes each of them where it is mounted.

type Action = 'read' | 'delete' | 'manage'
type Resource = 'post' | 'file' | 'access-admin'

function makeEngine() {
  const adapter = new IamMemoryAdapter<Action, Resource, 'viewer', string>({
    roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
    assignments: { alice: ['viewer'] },
  })
  return new IamEngine<Action, Resource, 'viewer', string>({ adapter, cacheTTL: 0 })
}

/** Express 4's handler, as `@types/express` 4 writes it: its route params are text only, and it returns `void`. */
type Express4Handler = (
  req: Omit<Request, 'params'> & { params: Record<string, string> },
  res: Response,
  next: NextFunction,
) => void

/** The app every test mounts on, laid out as the Express page lays it out. */
function mountedApp() {
  const engine = makeEngine()
  const app = express()
  const router = express.Router()
  const authorize = (req: Req) => (req.user ? { id: req.user.id } : false)

  app.use(express.json())
  app.use('/api', iamAccessMiddleware(engine, { getUserId: (req) => req.user?.id ?? null }))
  router.use(iamAccessMiddleware(engine))

  app.get('/posts/:id', iamGuard(engine, 'read', 'post'), (req, res) => {
    res.json({ id: req.params.id })
  })
  router.delete('/orgs/:orgId/posts/:postId', iamGuard(engine, 'delete', 'post'), (_req, res) => {
    res.status(204).end()
  })
  // A guard built apart from the route it guards, with no route to infer from.
  const readFile = iamGuard(engine, 'read', 'file')
  app.get('/files/*rest', readFile, (_req, res) => {
    res.end()
  })
  app.get('/docs{/*rest}', readFile, (_req, res) => {
    res.end()
  })
  app.use('/static', iamGuard(engine, 'read', 'file', { getResourceId: (req) => req.path }), express.static('.'))

  app.use('/access-admin', iamAdminRouter(engine, { authorize })(Router))
  router.use('/access-admin', express.json(), iamAdminRouter(engine, { authorize })(express.Router))
  router.use(
    '/iam',
    iamAdminRouter(engine, { authorize })(() => express.Router()),
  )
  app.use('/v1', router)
  return app
}

describe('the Express gates mount on Express with no cast', () => {
  it('mounts iamAccessMiddleware, iamGuard and iamAdminRouter on an app and a router', () => {
    expect(typeof mountedApp()).toBe('function')
  })

  it('types each gate as a handler Express 5 and Express 4 take', () => {
    const engine = makeEngine()
    expectTypeOf(iamAccessMiddleware(engine)).toExtend<RequestHandler>()
    expectTypeOf(iamGuard(engine, 'read', 'post')).toExtend<RequestHandler>()
    expectTypeOf(iamGuard(engine, 'read', 'post')).toExtend<RequestHandler<{ id: string }>>()
    expectTypeOf(iamAccessMiddleware(engine)).toExtend<Express4Handler>()
    expectTypeOf(iamGuard(engine, 'read', 'post')).toExtend<Express4Handler>()
    expectTypeOf<Middleware>().toExtend<RequestHandler>()
    // The admin router is the router the factory was handed, which Express mounts as a handler.
    expectTypeOf(iamAdminRouter(engine, { authorize: () => false })(Router)).toEqualTypeOf<express.Router>()
  })

  // Express infers a route's params and body types from every handler on it, so a gate must give it none.
  it('leaves the route handler after a gate typed by its route', () => {
    const engine = makeEngine()
    const app = express()
    app.get('/orgs/:orgId/posts/:postId', iamGuard(engine, 'read', 'post'), (req, res) => {
      expectTypeOf(req.params).toEqualTypeOf<{ orgId: string } & { postId: string }>()
      res.json({ post: req.params.postId })
    })
    app.post('/posts', iamGuard(engine, 'read', 'post'), (req, res) => {
      expectTypeOf(req.body).toBeAny()
      res.status(201).json({ title: req.body.title })
    })
    app.get('/files/*rest', iamAccessMiddleware(engine), (req, res: Response<{ path: string }>) => {
      expectTypeOf(req.params.rest).toEqualTypeOf<string[]>()
      res.json({ path: req.params.rest.join('/') })
    })
    expect(typeof app).toBe('function')
  })

  it('answers through each mount: no user is a 401', async () => {
    const app = mountedApp()
    expect((await throughExpress(app, '/posts/1')).status).toBe(401)
    expect((await throughExpress(app, '/access-admin/policies')).status).toBe(401)
    expect((await throughExpress(app, '/v1/iam/roles')).status).toBe(401)
  })
})

describe('the extractors read the request as the reader types it', () => {
  it('hands an extractor with no annotation the request as `Req`, custom fields included', () => {
    const engine = makeEngine()
    const gate = iamGuard(engine, 'read', 'post', {
      getUserId: (req) => req.user?.id ?? null,
      getScope: (req) => req.params?.orgId,
      getEnvironment: (req) => ({ tenant: typeof req.tenant === 'string' ? req.tenant : 'none' }),
    })
    expectTypeOf(gate).toExtend<RequestHandler>()
    expectTypeOf<Parameters<NonNullable<IamExpress.IOptions['getUserId']>>[0]>().toEqualTypeOf<Req>()
  })

  it("hands an extractor that names Express's Request that Request", () => {
    const engine = makeEngine()
    const gate = iamGuard(engine, 'read', 'post', {
      getUserId: (req: Request) => req.get('x-subject') ?? null,
      getScope: (req) => (typeof req.params.orgId === 'string' ? req.params.orgId : undefined),
    })
    const middleware = iamAccessMiddleware(engine, {
      getAction: (req: Request<{ id: string }>) => (req.method === 'DELETE' ? 'delete' : 'read'),
    })
    const admin = iamAdminRouter(engine, { authorize: (req: Request) => req.accepts('json') === 'json' })
    expectTypeOf(gate).toExtend<RequestHandler>()
    expectTypeOf(middleware).toExtend<RequestHandler>()
    expectTypeOf(admin(Router)).toEqualTypeOf<express.Router>()
  })

  // Code written before the gates took Express's request typed a shared extractor for any object, beside one with no
  // annotation that reads `Req`'s fields. The wider type must not take those fields from the other one.
  it('leaves an extractor with no annotation reading `Req` beside one typed for any object', () => {
    const engine = makeEngine()
    const getUserId = (req: object) => ('session' in req ? 'u1' : null)
    const gate = iamGuard(engine, 'delete', 'post', {
      getUserId,
      getResourceAttributes: (req) => ({ id: req.params?.id ?? '' }),
    })
    const middleware = iamAccessMiddleware(engine, {
      getUserId,
      getScope: (req) => req.params?.orgId,
    })
    const admin = iamAdminRouter(engine, {
      authorize: (req) => (req.user ? { id: req.user.id } : false),
      onUnauthorized: (req: object, res) => res.status('session' in req ? 403 : 401).json({}),
    })
    expectTypeOf(gate).toExtend<RequestHandler>()
    expectTypeOf(middleware).toExtend<RequestHandler>()
    expectTypeOf(admin(Router)).toEqualTypeOf<express.Router>()
  })
})

type ExpressApp = (req: IncomingMessage, res: ServerResponse) => void

/** Runs a GET of `url` through a real Express app, as Node hands a request over, with no port. */
function throughExpress(app: ExpressApp, url: string): Promise<{ status: number }> {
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
    res.on('finish', () => resolve({ status: res.statusCode }))
    res.on('error', reject)
    app(req, res)
  })
}
