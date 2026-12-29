import { Hono } from 'hono'
import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine'
import { iamAccessMiddleware as expressAccess, iamGuard as expressGuard, iamAdminRouter } from '../express'
import { iamAccessMiddleware as honoAccess, iamGuard as honoGuard, iamBindAdminRouter } from '../hono'
import { createIamAdminOperations, IamAuthorize, iamNestAccessGuard } from '../nest'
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
    // A key the sister gate reads: this one reads the id with the rest of the resource, from getResource.
    build: (o) => expressAccess(engine, o),
    fn: 'iamAccessMiddleware',
    framework: 'express',
    meant: 'getResource',
    misspelt: 'getResourceId',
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

// SECURITY: the check read only own enumerable keys, so a misspelt option a class defines, as a getter, a field set on
// its prototype or a method, or one `Object.create(defaults)` inherits, was ignored, and the default it left in place
// could allow.
describe('every server integration refuses an option key it does not read, wherever the options hold it', () => {
  /** Options that hold `key` the way a class or a prototype does. */
  const shapes = (key: string, value: unknown): readonly (readonly [string, object])[] => {
    class WithGetter {}
    Object.defineProperty(WithGetter.prototype, key, { configurable: true, get: () => value })
    class WithMethod {}
    Object.defineProperty(WithMethod.prototype, key, { configurable: true, value: () => value, writable: true })
    return [
      ['a getter of a class', new WithGetter()],
      ['a method of a class', new WithMethod()],
      ['a key Object.create inherits', Object.create({ [key]: value })],
      ['a key defined as not enumerable on an instance', Object.defineProperty(new WithGetter(), key, { value })],
    ]
  }

  /**
   * The options as the setup is handed them, not spread into a literal: a setup that needs `authorize` or `getUserId`
   * gets it as an own field of the same object.
   */
  const RAW: Readonly<Record<string, (o: object) => unknown>> = {
    'express iamAdminRouter': (o) => iamAdminRouter(engine, Object.assign(o, { authorize }) as never),
    'hono iamBindAdminRouter': (o) => iamBindAdminRouter(new Hono(), engine, Object.assign(o, { authorize }) as never),
    'nest createIamAdminOperations': (o) => createIamAdminOperations(engine, Object.assign(o, { authorize }) as never),
    'next withIamAccess': (o) =>
      withIamAccess(engine, 'read', 'post', handler, Object.assign(o, { getUserId: () => 'u' }) as never),
    'next createIamNextMiddleware': (o) =>
      createIamNextMiddleware(engine, Object.assign(o, { getUserId: () => 'u', rules: [] }) as never),
    'next createIamAdminHandlers': (o) => createIamAdminHandlers(engine, Object.assign(o, { authorize }) as never),
  }
  const raw = (setup: ISetup) => RAW[`${setup.framework} ${setup.fn}`] ?? ((o: object) => setup.build(o as never))

  for (const setup of SETUPS) {
    it.each(shapes(setup.misspelt, setup.value))(
      `${setup.framework} ${setup.fn} refuses ${setup.misspelt} held as %s`,
      (_shape, opts) => {
        const thrown = thrownBy(() => raw(setup)(opts))
        expect(thrown).toMatchObject({
          code: 'IAM_SERVER_OPTION_INVALID',
          meta: { fn: setup.fn, framework: setup.framework, reason: 'unknown-option' },
        })
        expect((thrown as { meta: { detail: string } }).meta.detail).toContain(`"${setup.meant}"`)
      },
    )
  }

  it.each(SETUPS)('control: $framework $fn takes $meant held as a getter of a class', (setup) => {
    class Options {}
    Object.defineProperty(Options.prototype, setup.meant, { configurable: true, get: () => setup.value })
    expect(thrownBy(() => raw(setup)(new Options()))).toBeUndefined()
  })
})

describe('a rule or a decorator built from a class is checked for near misses the same way', () => {
  class WithActions {
    get actions() {
      return 'approve'
    }
    get pattern() {
      return '/invoices'
    }
    get resource() {
      return 'invoice'
    }
  }

  it('createIamNextMiddleware refuses a rule whose class holds `actions`', () => {
    const thrown = thrownBy(() =>
      createIamNextMiddleware(engine, { getUserId: () => 'u', rules: [new WithActions() as never] }),
    )
    expect(thrown).toMatchObject({
      code: 'IAM_SERVER_OPTION_INVALID',
      meta: { fn: 'createIamNextMiddleware', option: 'rules', reason: 'unknown-option' },
    })
  })

  it('@IamAuthorize refuses metadata whose class holds `actions`', () => {
    const thrown = thrownBy(() =>
      IamAuthorize(new WithActions() as never)({}, 'approve', { value: () => undefined } as PropertyDescriptor),
    )
    expect(thrown).toMatchObject({
      code: 'IAM_SERVER_OPTION_INVALID',
      meta: { fn: 'IamAuthorize', option: 'actions', reason: 'unknown-option' },
    })
  })
})
