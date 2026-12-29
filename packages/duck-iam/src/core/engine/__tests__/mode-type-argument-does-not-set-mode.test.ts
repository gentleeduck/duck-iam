import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import * as express from '../../../server/express'
import { createIamSubjectCan, generateIamPermissionMap } from '../../../server/generic'
import * as hono from '../../../server/hono'
import * as nest from '../../../server/nest'
import * as next from '../../../server/next'
import { createIam } from '../../config/config'
import type { AccessControl } from '../../types'
import { IamEngine, iamEngine } from '../engine'
import type { Bound } from '../engine.bound'
import type { IamEngineTypes } from '../engine.types'

// Naming `TMode` does not set the optional `IConfig.mode`: the engine runs in production, `check()` returns a
// boolean, and `.allowed` is `undefined`, so a `toBeFalsy()` assertion checks nothing.
describe('the mode type argument does not set the mode', () => {
  const adapter = new IamMemoryAdapter({ roles: [] })

  it('omitting `mode` runs in production however `TMode` is written', async () => {
    const engine = new IamEngine<string, string, string, string, 'development'>({ adapter, cacheTTL: 0 })
    const verdict = await engine.check('u1', 'read', { attributes: {}, type: 'doc' })
    expect(typeof verdict, 'a production engine answers with a boolean, whatever TMode claims').toBe('boolean')
  })

  it('passing `mode` is what produces a decision object', async () => {
    const engine = new IamEngine<string, string, string, string, 'development'>({
      adapter,
      cacheTTL: 0,
      mode: 'development',
    })
    const verdict = await engine.check('u1', 'read', { attributes: {}, type: 'doc' })
    expect(typeof verdict).toBe('object')
    expect(verdict.allowed).toBe(false)
  })

  // `iamEngine` and `access.createEngine` must default `TMode` to the runtime default, `'production'`.
  it('the factory defaults TMode to the mode the runtime is actually in', async () => {
    const verdict = await iamEngine({ adapter, cacheTTL: 0 }).check('u1', 'read', { attributes: {}, type: 'doc' })
    expect(typeof verdict).toBe('boolean')
  })
})

// An engine whose mode follows NODE_ENV is typed with the union of both modes.
type AnyModeEngine = IamEngine<string, string, string, string, AccessControl.Mode>
type ProductionEngine = IamEngine<string, string, string, string, 'production'>
type DevelopmentEngine = IamEngine<string, string, string, string, 'development'>

// Compile-time checks: `bun run check-types` fails on these, not vitest.
function _modeTypes(anyMode: AnyModeEngine, production: ProductionEngine, development: DevelopmentEngine): void {
  const resource = { attributes: {}, type: 'doc' }
  // Either mode may be the one at runtime, so a trace is allowed and throws in production, as the docs say.
  void anyMode.explain('u1', 'read', resource)
  void anyMode.withTransaction({}).explain('u1', 'read', resource)
  void development.explain('u1', 'read', resource)
  // @ts-expect-error - a production engine has no trace
  void production.explain('u1', 'read', resource)
  // @ts-expect-error - a bound production engine has no trace either
  void production.withTransaction({}).explain('u1', 'read', resource)
  // @ts-expect-error - check() on an engine of either mode may answer with a decision, never only a boolean
  const asProduction: ProductionEngine = anyMode
  // @ts-expect-error - nor only a decision
  const asDevelopment: DevelopmentEngine = anyMode
  // A helper that takes either mode accepts both.
  const fromProduction: AnyModeEngine = production
  const fromDevelopment: AnyModeEngine = development
  void [asProduction, asDevelopment, fromProduction, fromDevelopment]
}
void _modeTypes

type BoundEngine<TMode extends AccessControl.Mode> = Bound.IamEngine<string, string, string, string, TMode>

// A bound engine declared TMode without `out`, so a development one passed where a production one is typed, and its
// check() answered a decision object where the type said a boolean.
function _boundModeTypes(
  anyMode: BoundEngine<AccessControl.Mode>,
  production: BoundEngine<'production'>,
  development: BoundEngine<'development'>,
): void {
  const resource = { attributes: {}, type: 'doc' }
  void development.explain('u1', 'read', resource)
  void anyMode.explain('u1', 'read', resource)
  // @ts-expect-error - a bound production engine has no trace
  void production.explain('u1', 'read', resource)
  // @ts-expect-error - a bound development engine is not a production one
  const asProduction: BoundEngine<'production'> = development
  // @ts-expect-error - nor one of either mode
  const anyAsProduction: BoundEngine<'production'> = anyMode
  // @ts-expect-error - nor is a production one a development one
  const asDevelopment: BoundEngine<'development'> = production
  const fromProduction: BoundEngine<AccessControl.Mode> = production
  void [asProduction, anyAsProduction, asDevelopment, fromProduction]
}
void _boundModeTypes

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

void [_typos, _spelledRight]

describe('the published types keep the mode', () => {
  // A declaration file prints a private member without its type (`private readonly _config;`). TMode is then read
  // only through conditional types, which TypeScript does not measure, so a build without the annotation let an
  // engine of either mode pass where a production engine was expected, and its check() typed as a boolean returned
  // a decision object. The annotation is what keeps the built types as strict as these sources.
  it('declares TMode covariant on the class', () => {
    const source = readFileSync(new URL('../engine.ts', import.meta.url), 'utf8')
    const header = /export class IamEngine<([^>]*?)>\s*\{/.exec(source)?.[1] ?? ''
    expect(header).toMatch(/\n\s*out TMode extends AccessControl\.Mode = 'production',/)
  })
})

// The `IConfig` JSDoc example, compiled by `bun run check-types` exactly as the comment prints it; the test below
// keeps the two in step.
function _iconfigExample(): void {
  // <iconfig-example>
  const config: IamEngineTypes.IConfig<string, string, string, string, 'development'> = {
    adapter: new IamMemoryAdapter(),
    defaultEffect: 'deny',
    mode: 'development',
  }
  // </iconfig-example>
  void config
}
void _iconfigExample

describe('the IConfig JSDoc example', () => {
  it('is the code compiled above', () => {
    const dedent = (lines: readonly string[]): string => {
      const indent = Math.min(...lines.filter((l) => l.trim() !== '').map((l) => l.length - l.trimStart().length))
      return lines
        .map((l) => l.slice(indent))
        .join('\n')
        .trim()
    }
    const types = readFileSync(new URL('../engine.types.ts', import.meta.url), 'utf8')
    const doc = /Configuration for creating an `IamEngine` instance\.[\s\S]*?```ts\n([\s\S]*?)\n\s*\*\s*```/.exec(
      types,
    )?.[1]
    const self = readFileSync(new URL(import.meta.url), 'utf8')
    const compiled = /\/\/ <iconfig-example>\n([\s\S]*?)\n\s*\/\/ <\/iconfig-example>/.exec(self)?.[1]
    expect(doc, 'the JSDoc block').toBeDefined()
    expect(compiled, 'the compiled copy').toBeDefined()
    expect(dedent((doc ?? '').split('\n').map((l) => l.replace(/^\s*\* ?/, '')))).toBe(
      dedent((compiled ?? '').split('\n')),
    )
  })
})
