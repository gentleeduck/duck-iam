import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine, iamEngine } from '../engine'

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
