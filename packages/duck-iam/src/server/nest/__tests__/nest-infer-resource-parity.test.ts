import { Controller, Get, type INestApplication, Module, VersioningType } from '@nestjs/common'
import { APP_GUARD, NestFactory, RouterModule } from '@nestjs/core'
import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine/engine'
import { IAM_UNKNOWN_RESOURCE, iamDefaultResource } from '../../generic'
import { IamAuthorize, iamNestAccessGuard } from '../index'

// Nest's `inferResource` must name the same resource as the shared `iamDefaultResource` (express, hono, next),
// or a policy written for one framework does not apply in another.

/**
 * What the router hands over for a route with an unnamed `*`: the rest of the path, as Express 4's `params[0]` or
 * Fastify's `params['*']`. The guard reads it as the id, and refuses a route whose wildcard it cannot read.
 */
function wildcardParams(key: '0' | '*', path: string, template: string | undefined): Record<string, string> {
  if (template === undefined || !/\*(?![A-Za-z_$])/.test(template)) return {}
  const bare = path.split('?')[0] ?? ''
  const prefix = template.slice(0, template.indexOf('*'))
  return { [key]: bare.startsWith(prefix) ? bare.slice(prefix.length) : bare.replace(/^\//, '') }
}

function makeCtx(opts: { method?: string; path?: string; routePath?: string }) {
  return {
    getHandler() {
      const handler = function h() {}
      Object.defineProperty(handler, '__accessMeta', { value: { infer: true } })
      return handler
    },
    switchToHttp() {
      return {
        getRequest() {
          return {
            headers: {},
            method: opts.method ?? 'GET',
            params: wildcardParams('0', opts.path ?? '/', opts.routePath),
            path: opts.path ?? '/',
            route: opts.routePath === undefined ? undefined : { path: opts.routePath },
            user: { id: 'u1' },
          }
        },
      }
    },
  }
}

async function inferredResource(opts: { path?: string; routePath?: string }): Promise<unknown> {
  const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: [] }), cacheTTL: 0 })
  const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
  await iamNestAccessGuard(engine)(makeCtx(opts))
  const call = can.mock.calls[0]
  can.mockRestore()
  if (call === undefined) return 'not checked'
  const resource = call[2]
  return typeof resource === 'object' && resource !== null ? Reflect.get(resource, 'type') : resource
}

// INFO: a request with no route template, such as one no route matched.
describe('no route template: agrees with iamDefaultResource', () => {
  it.each([
    '/posts/42',
    '/orgs/o1/members/m2',
    '/admin',
    '/',
    '/admin/%252e%252e/posts',
    '/%zz/admin',
    '/posts/%252e%252e/admin',
    '/posts/../admin',
  ])('%s', async (path) => {
    expect(await inferredResource({ path })).toBe(iamDefaultResource(path).type)
  })

  // Control: the agreement above is not "both say unknown for everything".
  it('control: a plain path still yields its own first segment', () => {
    expect(iamDefaultResource('/posts/42').type).toBe('posts')
    expect(iamDefaultResource('/admin/%252e%252e/posts').type).toBe(IAM_UNKNOWN_RESOURCE)
  })
})

// SECURITY: `'*'` is the engine's wildcard sentinel, so a `@Get('*')` route must not be typed as `*`.
describe('route template', () => {
  it.each([
    ['/posts/:id', 'posts'],
    ['/orgs/:orgId/members/:id', 'orgs'],
    ['/admin', 'admin'],
    ['/', 'root'],
    ['/secrets/*', 'secrets'],
    ['/*', IAM_UNKNOWN_RESOURCE],
    ['*', IAM_UNKNOWN_RESOURCE],
    ['/:id', 'root'],
    // SECURITY: router syntax matches other text than itself, so it names no type.
    ['/posts{/:slug}/:id', IAM_UNKNOWN_RESOURCE],
    ['/v:version/admin', IAM_UNKNOWN_RESOURCE],
  ])('%s -> %s', async (routePath, expected) => {
    expect(await inferredResource({ path: '/whatever/1', routePath })).toBe(expected)
  })

  it('names the same resource as the raw-path branch for the common shape', async () => {
    expect(await inferredResource({ path: '/posts/42', routePath: '/posts/:id' })).toBe(
      await inferredResource({ path: '/posts/42' }),
    )
  })
})

// SECURITY: express matches `/public/*` for `/public/../admin`, so the ambiguity check must run before the template.
describe('an ambiguous path outranks a matched route template', () => {
  it.each([
    ['/public/../admin', '/public/*'],
    ['/public/%2e%2e/admin', '/public/*'],
    ['/posts/../../etc/passwd', '/posts/:id'],
    ['/a/./b', '/a/*'],
  ])('%s matched as %s still names no resource', async (path, routePath) => {
    // Refused by the engine as the unknown type, or before it, where the wildcard names the file in more than one way.
    expect([IAM_UNKNOWN_RESOURCE, 'not checked']).toContain(await inferredResource({ path, routePath }))
  })

  it('control: the same template with an unambiguous path names its resource', async () => {
    // Without this, a guard that refused every templated request would pass.
    expect(await inferredResource({ path: '/public/index.html', routePath: '/public/*' })).toBe('public')
    expect(await inferredResource({ path: '/posts/42', routePath: '/posts/:id' })).toBe('posts')
  })
})

// SECURITY: `@nestjs/platform-fastify` hands over Fastify's request, which has no `path` and no `route`: the path is in
// `url`, with the query, and the template in `routeOptions.url`. Read as Express's, every route was the resource `root`,
// and a deny on `admin` never applied.
function makeFastifyCtx(opts: { url: string; routeUrl?: string }) {
  return {
    getHandler() {
      const handler = function h() {}
      Object.defineProperty(handler, '__accessMeta', { value: { infer: true } })
      return handler
    },
    switchToHttp() {
      return {
        getRequest() {
          return {
            headers: {},
            method: 'GET',
            params: wildcardParams('*', opts.url, opts.routeUrl),
            routeOptions: opts.routeUrl === undefined ? {} : { url: opts.routeUrl },
            url: opts.url,
            user: { id: 'u1' },
          }
        },
      }
    },
  }
}

async function inferredFastifyResource(opts: { url: string; routeUrl?: string }): Promise<unknown> {
  const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: [] }), cacheTTL: 0 })
  const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
  await iamNestAccessGuard(engine)(makeFastifyCtx(opts))
  const call = can.mock.calls[0]
  can.mockRestore()
  if (call === undefined) return 'not checked'
  const resource = call[2]
  return typeof resource === 'object' && resource !== null ? Reflect.get(resource, 'type') : resource
}

describe('a Fastify request', () => {
  it.each([
    ['/admin/1', '/admin/:id', 'admin'],
    ['/posts/42?draft=1', '/posts/:id', 'posts'],
    ['/orgs/o1/members/m2', '/orgs/:orgId/members/:id', 'orgs'],
    ['/whatever', '/*', IAM_UNKNOWN_RESOURCE],
  ])('%s matched as %s names %s', async (url, routeUrl, expected) => {
    expect(await inferredFastifyResource({ routeUrl, url })).toBe(expected)
  })

  it('with no template, names the first segment of its path, not of its query', async () => {
    expect(await inferredFastifyResource({ url: '/admin/1?next=/posts' })).toBe('admin')
    expect(await inferredFastifyResource({ url: '/?next=/admin' })).toBe('root')
  })

  it.each([
    ['/public/../admin', '/public/*'],
    ['/public/%2e%2e/admin', '/public/*'],
    ['/posts/../../etc/passwd?x=1', '/posts/:id'],
  ])('%s matched as %s still names no resource', async (url, routeUrl) => {
    expect([IAM_UNKNOWN_RESOURCE, 'not checked']).toContain(await inferredFastifyResource({ routeUrl, url }))
  })
})

// SECURITY: a global prefix, a URI version and a RouterModule path all sit in front of the route's own path, so the
// template's first segment was `api`, `v1` or the module's path. Every route was checked as that type, with the real
// type nowhere, and a deny on `admin` never fired. The type now comes from the controller's and the handler's own
// paths.
describe('under a global prefix, a version or a module path (a real Nest app)', () => {
  /** Applies method decorators as TypeScript does, last listed first. */
  function decorate(target: { prototype: object }, key: string, ...decorators: MethodDecorator[]): void {
    let descriptor = Object.getOwnPropertyDescriptor(target.prototype, key) as PropertyDescriptor
    for (const decorator of [...decorators].reverse()) {
      descriptor = (decorator(target.prototype, key, descriptor) as PropertyDescriptor | undefined) ?? descriptor
    }
    Object.defineProperty(target.prototype, key, descriptor)
  }

  function controller(paths?: string | string[], handlerPaths?: string | string[]) {
    class Routes {
      show() {
        return 'ok'
      }
    }
    decorate(Routes, 'show', Get(handlerPaths as string), IamAuthorize())
    Controller(paths as string)(Routes)
    return Routes
  }

  /** The `type/id` the guard asks the engine about for each of `paths`, in an app with `controllers`. */
  async function checked(
    opts: { controllers?: object[]; imports?: object[]; setup?: (app: INestApplication) => void },
    ...paths: string[]
  ): Promise<string[]> {
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: [] }), cacheTTL: 0 })
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const guard = iamNestAccessGuard(engine, { getUserId: () => 'u1' })
    class AppModule {}
    Module({
      controllers: opts.controllers as never,
      imports: opts.imports as never,
      providers: [{ provide: APP_GUARD, useValue: { canActivate: guard } }],
    })(AppModule)
    const app = await NestFactory.create(AppModule, { logger: false })
    opts.setup?.(app)
    await app.listen(0, '127.0.0.1')
    const out: string[] = []
    try {
      const base = await app.getUrl()
      for (const path of paths) {
        can.mockClear()
        const status = (await fetch(`${base.replace('[::1]', '127.0.0.1')}${path}`)).status
        const resource = can.mock.calls[0]?.[2]
        out.push(`${status} ${resource?.type}/${resource?.id}`)
      }
    } finally {
      await app.close()
    }
    return out
  }

  it('app.setGlobalPrefix("api") checks the route, not the prefix', async () => {
    const admin = controller('admin', ':id')
    expect(await checked({ controllers: [admin], setup: (app) => app.setGlobalPrefix('api') }, '/api/admin/1')).toEqual(
      ['200 admin/1'],
    )
  })

  it('URI versioning checks the route, not the version', async () => {
    const admin = controller('admin', ':id')
    const setup = (app: INestApplication) => app.enableVersioning({ defaultVersion: '1', type: VersioningType.URI })
    expect(await checked({ controllers: [admin], setup }, '/v1/admin/1')).toEqual(['200 admin/1'])
  })

  it('a RouterModule path checks the route, not the module path', async () => {
    class UsersModule {}
    Module({ controllers: [controller('users', ':id')] })(UsersModule)
    const imports = [UsersModule, RouterModule.register([{ module: UsersModule, path: 'mod' }])]
    expect(await checked({ imports }, '/mod/users/5')).toEqual(['200 users/5'])
  })

  // SECURITY: `/api` is not the home page. Checked as `root`, a user who may read the home page read it.
  it('a route at the root of its controller is refused under a prefix', async () => {
    const home = controller(undefined, undefined)
    expect(await checked({ controllers: [home], setup: (app) => app.setGlobalPrefix('api') }, '/api')).toEqual([
      `200 ${IAM_UNKNOWN_RESOURCE}/undefined`,
    ])
  })

  // INFO: Nest registers every pair of a controller path and a handler path, so the route that matched decides.
  it('a controller and a handler with several paths check the pair that matched', async () => {
    const posts = controller(['posts', 'articles'], [':id', 'by/:id'])
    const setup = (app: INestApplication) => app.setGlobalPrefix('api')
    expect(await checked({ controllers: [posts], setup }, '/api/posts/3', '/api/articles/by/3')).toEqual([
      '200 posts/3',
      '200 articles/3',
    ])
  })

  it('control: with no prefix, the route was already its own type', async () => {
    expect(await checked({ controllers: [controller('admin', ':id')] }, '/admin/1')).toEqual(['200 admin/1'])
  })

  // SECURITY: read as text, `posts{/:slug}` was the type `posts{`, which a deny on `posts` does not cover, while
  // Express's own middleware checks `/posts/1` as `posts`.
  it('a route path written in router syntax names no type', async () => {
    const posts = controller('posts{/:slug}', ':id')
    expect(await checked({ controllers: [posts] }, '/posts/1', '/posts/s/1')).toEqual([
      `200 ${IAM_UNKNOWN_RESOURCE}/1`,
      `200 ${IAM_UNKNOWN_RESOURCE}/1`,
    ])
  })

  // SECURITY: on Express, Nest renames `@Get('*')` to `{*path}`, and the guard read no id from it, so a deny on one
  // file never fired there, while Fastify's `params['*']` was read.
  it('a wildcard route checks the file it matched, as on Fastify', async () => {
    const files = controller('files', '*')
    const setup = (app: INestApplication) => app.setGlobalPrefix('api')
    const paths = ['/api/files/secret.txt', '/api/files/2026/plan.txt', '/api/files/']
    expect(await checked({ controllers: [files], setup }, ...paths)).toEqual([
      '200 files/secret.txt',
      '200 files/2026/plan.txt',
      '200 files/undefined',
    ])
  })

  // On Express 5 Nest renames a legacy `*` to `{*path}` at the end of a route and to `*path<offset>` within one, so the
  // `*` of the route's own path never equalled the matched template's segment, and a controller with several paths
  // refused every such route as one it could not place.
  it('a controller with several paths reads a legacy wildcard route that Nest renamed', async () => {
    const files = controller(['posts', 'articles'], ['files/*', 'raw/*/meta'])
    const paths = ['/posts/files/a.txt', '/articles/files/a.txt', '/posts/raw/a/meta']
    expect(await checked({ controllers: [files] }, ...paths)).toEqual([
      '200 posts/a.txt',
      '200 articles/a.txt',
      '200 posts/a',
    ])
  })

  // SECURITY: the literal segments still decide, so a template that matches no own path stays unplaced.
  it('control: a wildcard of the template stands only for a wildcard of the own path', async () => {
    const posts = controller(['posts', 'articles'], ':id')
    expect(await checked({ controllers: [posts] }, '/posts/1', '/articles/2')).toEqual([
      '200 posts/1',
      '200 articles/2',
    ])
  })

  // SECURITY: a trailing slash leaves an empty last segment in the list Express 5 hands a wildcard, as
  // `['secret.txt', '']`, and the handler gets that list. Read as `secret.txt`, the check would name one file while a
  // handler that opens `secret.txt/`, another key in an object store, or the last segment, `''`, serves another. So it
  // is refused before the engine, as Fastify's `secret.txt/` is. A plain `:id` gets no empty segment and is checked.
  it('a trailing slash on a wildcard route is refused, not read as the file without it', async () => {
    const files = controller('files', '*')
    const posts = controller('posts', ':id')
    const setup = (app: INestApplication) => app.setGlobalPrefix('api')
    const paths = ['/api/files/secret.txt/', '/api/files/2026/plan.txt/', '/api/files/secret.txt', '/api/posts/42/']
    expect(await checked({ controllers: [files, posts], setup }, ...paths)).toEqual([
      '403 undefined/undefined',
      '403 undefined/undefined',
      '200 files/secret.txt',
      '200 posts/42',
    ])
  })
})

/** A context as Nest builds it: the controller class from `getClass`, decorated as `paths` and `handlerPaths` say. */
function makeDecoratedCtx(opts: {
  paths: unknown
  handlerPaths: unknown
  routePath?: string
  path?: string
  host?: string
}) {
  class Routes {}
  const handler = function show() {}
  IamAuthorize()({}, 'show', { configurable: true, value: handler, writable: true })
  Reflect.defineMetadata('path', opts.paths, Routes)
  if (opts.host !== undefined) Reflect.defineMetadata('host', opts.host, Routes)
  Reflect.defineMetadata('path', opts.handlerPaths, handler)
  return {
    getClass: () => Routes,
    getHandler: () => handler,
    switchToHttp: () => ({
      getRequest: () => ({
        headers: {},
        method: 'GET',
        params: {},
        path: opts.path ?? '/api/whatever/1',
        route: opts.routePath === undefined ? undefined : { path: opts.routePath },
        user: { id: 'u1' },
      }),
    }),
  }
}

async function inferredDecoratedResource(opts: Parameters<typeof makeDecoratedCtx>[0]): Promise<unknown> {
  const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: [] }), cacheTTL: 0 })
  const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
  await iamNestAccessGuard(engine)(makeDecoratedCtx(opts))
  return can.mock.calls[0]?.[2]?.type
}

describe("the route's own paths", () => {
  it.each([
    ['admin', ':id', 'admin'],
    ['/admin/', '/:id', 'admin'],
    [':tenant', 'posts/:id', 'posts'],
    ['files', '*', 'files'],
    ['/', '*', IAM_UNKNOWN_RESOURCE],
    ['%61dmin', ':id', IAM_UNKNOWN_RESOURCE],
    ['posts{/:slug}', ':id', IAM_UNKNOWN_RESOURCE],
    [':tenant', 'files{.:ext}', IAM_UNKNOWN_RESOURCE],
    ['v:version', 'admin/:id', IAM_UNKNOWN_RESOURCE],
    ['posts(.*)', ':id', IAM_UNKNOWN_RESOURCE],
    ['posts', 'ab?cd', 'posts'],
  ])('@Controller(%j) @Get(%j) is %s, whatever the prefix', async (paths, handlerPaths, expected) => {
    expect(await inferredDecoratedResource({ handlerPaths, paths, routePath: '/api/v1/x/y' })).toBe(expected)
  })

  // SECURITY: a controller with no literal path of its own was the type `root` under a RouterModule path, a global
  // prefix, a URI version or a host, so a user who may read the home page read those routes, `:id` routes included.
  it.each([
    ['a global prefix', '/', '/api'],
    ['a URI version', '/', '/v1'],
    ['a RouterModule path', '/', '/mod'],
    ['a RouterModule path that is a parameter', '/', '/:tenant'],
    ['a prefix, for an :id route', ':id', '/api/:id'],
  ])('a route with no literal path of its own is refused under %s', async (_label, handlerPaths, routePath) => {
    expect(await inferredDecoratedResource({ handlerPaths, paths: '/', routePath })).toBe(IAM_UNKNOWN_RESOURCE)
  })

  it('a route with no literal path of its own is refused on a host-bound controller', async () => {
    expect(
      await inferredDecoratedResource({ handlerPaths: '/', host: 'admin.example.com', paths: '/', routePath: '/' }),
    ).toBe(IAM_UNKNOWN_RESOURCE)
  })

  it.each([
    ['the home page', '/', '/'],
    ['an :id route at the root', ':id', '/:id'],
  ])('control: %s, at the root of the app, is still the root', async (_label, handlerPaths, routePath) => {
    expect(await inferredDecoratedResource({ handlerPaths, paths: '/', routePath })).toBe('root')
  })

  it('several paths of one type need no template', async () => {
    expect(await inferredDecoratedResource({ handlerPaths: [':id', 'by/:id'], paths: 'posts' })).toBe('posts')
  })

  // SECURITY: with no template, or one that none of the pairs ends, nothing says which pair matched.
  it('several paths of different types, and no template to tell them apart, are refused', async () => {
    const paths = ['posts', 'admin']
    expect(await inferredDecoratedResource({ handlerPaths: ':id', paths })).toBe(IAM_UNKNOWN_RESOURCE)
    expect(await inferredDecoratedResource({ handlerPaths: ':id', paths, routePath: '/api/other/:id' })).toBe(
      IAM_UNKNOWN_RESOURCE,
    )
    expect(await inferredDecoratedResource({ handlerPaths: ':id', paths, routePath: '/api/admin/:id' })).toBe('admin')
  })

  it.each([
    ['a number', 42],
    ['an empty list', []],
    ['a list with a number', ['posts', 7]],
  ])('refuses a path that is %s', async (_name, paths) => {
    expect(await inferredDecoratedResource({ handlerPaths: ':id', paths })).toBe(IAM_UNKNOWN_RESOURCE)
  })

  it('still refuses an ambiguous path first', async () => {
    expect(await inferredDecoratedResource({ handlerPaths: '*', path: '/api/files/../admin', paths: 'files' })).toBe(
      IAM_UNKNOWN_RESOURCE,
    )
  })
})
