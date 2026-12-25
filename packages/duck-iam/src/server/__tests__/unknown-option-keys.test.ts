import { Hono } from 'hono'
import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine'
import { iamAccessMiddleware as expressAccess, iamGuard as expressGuard, iamAdminRouter } from '../express'
import { iamAccessMiddleware as honoAccess, iamGuard as honoGuard, iamBindAdminRouter } from '../hono'
import { createIamAdminOperations, iamNestAccessGuard } from '../nest'
import { createIamAdminHandlers, createIamNextMiddleware, withIamAccess } from '../next'

// SECURITY: an option key an integration does not read was ignored, so `getAttributes` for `getResourceAttributes`
// left the guard checking no attributes, and a deny that reads them never fired: the request was allowed. TypeScript
// catches the key only in an object literal written at the call, never in one built first, and JavaScript never.

const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: [] }), cacheTTL: 0 })
const authorize = () => true
const handler = async () => Response.json({})
const fn = () => undefined

/** What a setup call throws, or `undefined`. */
function thrownBy(setup: () => unknown): unknown {
  try {
    setup()
  } catch (err) {
    return err
  }
  return undefined
}

interface ISetup {
  readonly framework: string
  readonly fn: string
  readonly build: (opts: never) => unknown
  /** A key the integration does not read, and the one it reads that the key was meant as. */
  readonly misspelt: string
  readonly meant: string
  readonly value: unknown
}

const SETUPS: readonly ISetup[] = [
  {
    build: (o) => expressGuard(engine, 'read', 'post', o),
    fn: 'iamGuard',
    framework: 'express',
    meant: 'getResourceAttributes',
    misspelt: 'getAttributes',
    value: fn,
  },
  {
    // The key the sister gate reads: this one takes the attributes from getResource.
    build: (o) => expressAccess(engine, o),
    fn: 'iamAccessMiddleware',
    framework: 'express',
    meant: 'getResource',
    misspelt: 'getResourceAttributes',
    value: fn,
  },
  {
    build: (o: object) => iamAdminRouter(engine, { authorize, ...o }),
    fn: 'iamAdminRouter',
    framework: 'express',
    meant: 'onAdminMutation',
    misspelt: 'onMutation',
    value: fn,
  },
  {
    build: (o) => honoGuard(engine, 'read', 'post', o),
    fn: 'iamGuard',
    framework: 'hono',
    meant: 'getResourceAttributes',
    misspelt: 'getAttributes',
    value: fn,
  },
  {
    build: (o) => honoAccess(engine, o),
    fn: 'iamAccessMiddleware',
    framework: 'hono',
    meant: 'trustCloudflareHeaders',
    misspelt: 'trustCloudflareHeader',
    value: false,
  },
  {
    build: (o: object) => iamBindAdminRouter(new Hono(), engine, { authorize, ...o }),
    fn: 'iamBindAdminRouter',
    framework: 'hono',
    meant: 'csrfCheck',
    misspelt: 'csrfChek',
    value: false,
  },
  {
    build: (o) => iamNestAccessGuard(engine, o),
    fn: 'iamNestAccessGuard',
    framework: 'nest',
    meant: 'getResourceAttributes',
    misspelt: 'getResourceAttrs',
    value: fn,
  },
  {
    build: (o: object) => createIamAdminOperations(engine, { authorize, ...o }),
    fn: 'createIamAdminOperations',
    framework: 'nest',
    meant: 'onForbidden',
    misspelt: 'onForbiden',
    value: fn,
  },
  {
    build: (o: object) => withIamAccess(engine, 'read', 'post', handler, { getUserId: () => 'u', ...o }),
    fn: 'withIamAccess',
    framework: 'next',
    meant: 'getScope',
    misspelt: 'getScopes',
    value: fn,
  },
  {
    build: (o: object) => createIamNextMiddleware(engine, { getUserId: () => 'u', rules: [], ...o }),
    fn: 'createIamNextMiddleware',
    framework: 'next',
    meant: 'onDenied',
    misspelt: 'onDeny',
    value: fn,
  },
  {
    build: (o: object) => createIamAdminHandlers(engine, { authorize, ...o }),
    fn: 'createIamAdminHandlers',
    framework: 'next',
    meant: 'allowStringActor',
    misspelt: 'allowStringActors',
    value: false,
  },
]

describe('every server integration refuses an option key it does not read', () => {
  it.each(SETUPS)(
    '$framework $fn refuses $misspelt at setup, naming $meant',
    ({ build, fn, framework, meant, misspelt, value }) => {
      const thrown = thrownBy(() => build({ [misspelt]: value } as never))
      expect(thrown).toMatchObject({
        code: 'IAM_SERVER_OPTION_INVALID',
        meta: { fn, framework, option: misspelt, reason: 'unknown-option' },
      })
      expect((thrown as { meta: { detail: string } }).meta.detail).toContain(`"${meant}"`)
    },
  )

  it.each(SETUPS)('control: $framework $fn takes $meant', ({ build, meant, value }) => {
    expect(thrownBy(() => build({ [meant]: value } as never))).toBeUndefined()
  })

  it.each([
    ['express iamGuard', () => expressGuard(engine, 'read', 'post', 'org-1' as never)],
    ['hono iamGuard', () => honoGuard(engine, 'read', 'post', 'org-1' as never)],
    ['nest iamNestAccessGuard', () => iamNestAccessGuard(engine, 'org-1' as never)],
    ['next withIamAccess', () => withIamAccess(engine, 'read', 'post', handler, 'org-1' as never)],
  ])('%s refuses options that are not an object, such as a scope passed in their place', (_name, setup) => {
    expect(thrownBy(setup)).toMatchObject({
      code: 'IAM_SERVER_OPTION_INVALID',
      meta: { option: 'opts', reason: 'not-an-object' },
    })
  })

  // A rule with `actions` fell back to the action the method implies, which a role may hold.
  it('createIamNextMiddleware refuses a rule key it does not read, naming the rule', () => {
    const thrown = thrownBy(() =>
      createIamNextMiddleware(engine, {
        getUserId: () => 'u',
        rules: [
          { pattern: '/posts', resource: 'post' },
          { actions: 'approve', pattern: '/invoices', resource: 'invoice' } as never,
        ],
      }),
    )
    expect(thrown).toMatchObject({
      code: 'IAM_SERVER_OPTION_INVALID',
      meta: { fn: 'createIamNextMiddleware', framework: 'next', option: 'rules', reason: 'unknown-option' },
    })
    expect((thrown as { meta: { detail: string } }).meta.detail).toContain('rules[1]')
    expect((thrown as { meta: { detail: string } }).meta.detail).toContain('"action"')
  })
})
