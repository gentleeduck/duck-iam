import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import * as express from '../../../server/express'
import { createIamSubjectCan, generateIamPermissionMap } from '../../../server/generic'
import * as hono from '../../../server/hono'
import * as nest from '../../../server/nest'
import * as next from '../../../server/next'
import { createIam } from '../../config/config'

// A server helper infers the engine's unions from the engine and from the literals it is given. A typo there must not
// widen the union and compile, or a guard for 'delte' is a deny that never fires. Each case below is checked by
// `bun run check-types`: a line that compiles leaves its `@ts-expect-error` unused, and that is an error.

const access = createIam({
  actions: ['read', 'update', 'delete'] as const,
  resources: ['post'] as const,
  roles: ['viewer', 'editor'] as const,
  scopes: ['acme', 'globex'] as const,
})
const production = access.createEngine({ adapter: new IamMemoryAdapter() })
const development = access.createEngine({ adapter: new IamMemoryAdapter(), mode: 'development' })
const handler: next.RouteHandler = async () => new Response('ok')

async function _typos(): Promise<void> {
  // @ts-expect-error - an action typo, production
  express.iamGuard(production, 'delte', 'post')
  // @ts-expect-error - an action typo, development
  express.iamGuard(development, 'delte', 'post')
  // @ts-expect-error - a resource typo
  express.iamGuard(production, 'delete', 'psot')
  // @ts-expect-error - a scope typo
  express.iamGuard(production, 'delete', 'post', { scope: 'acem' })
  // @ts-expect-error - an action typo
  hono.iamGuard(production, 'delte', 'post')
  // @ts-expect-error - a scope typo
  express.iamAccessMiddleware(production, { getScope: () => 'acem' })
  // @ts-expect-error - an action typo
  hono.iamAccessMiddleware(production, { getAction: () => 'delte' })
  // @ts-expect-error - an action typo
  next.withIamAccess(production, 'delte', 'post', handler)
  // @ts-expect-error - an action typo
  await next.checkIamAccess(production, 'u1', 'delte', 'post')
  // @ts-expect-error - a scope typo
  await next.checkIamAccessWith(production, 'u1', 'delete', 'post', { scope: 'acem' })
  // @ts-expect-error - an action typo
  await next.getIamPermissions(production, 'u1', [{ action: 'delte', resource: 'post' }])
  // @ts-expect-error - an action typo in a rule
  next.createIamNextMiddleware(production, {
    getUserId: () => 'u1',
    rules: [{ action: 'delte', pattern: '/p', resource: 'post' }],
  })
  // @ts-expect-error - a scope typo
  nest.iamNestAccessGuard(production, { getScope: () => 'acem' })
  const can = createIamSubjectCan(production, 'u1')
  // @ts-expect-error - an action typo
  await can('delte', 'post')
  // @ts-expect-error - an action typo
  await generateIamPermissionMap(production, 'u1', [{ action: 'delte', resource: 'post' }])
}

async function _spelledRight(): Promise<void> {
  express.iamGuard(production, 'delete', 'post', { scope: 'acme' })
  await next.checkIamAccess(development, 'u1', 'read', 'post')
  await generateIamPermissionMap(production, 'u1', [{ action: 'read', resource: 'post' }])
  await development.explain('u1', 'read', { attributes: {}, type: 'post' })
}

describe('a typed engine keeps its unions in the server helpers', () => {
  it('is checked by check-types; at runtime the cases only need to exist', () => {
    expect([typeof _typos, typeof _spelledRight]).toEqual(['function', 'function'])
  })
})
