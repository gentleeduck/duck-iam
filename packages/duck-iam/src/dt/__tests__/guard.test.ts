import { fileURLToPath } from 'node:url'
import { runInNewContext } from 'node:vm'
import { build } from 'tsdown'
import { afterEach, describe, expect, it } from 'vitest'
import { isDevtoolsAllowed } from '../lib/guard'
import type { IamIDevtoolsEngine } from '../lib/types'

function baseEngine(): IamIDevtoolsEngine {
  const notCalled = async (): Promise<never> => {
    throw new Error('the guard must not touch the engine beyond its mode')
  }
  return {
    admin: {
      assignRole: notCalled,
      export: notCalled,
      getAttributes: notCalled,
      getPolicy: notCalled,
      getRole: notCalled,
      listPolicies: notCalled,
      listRoles: notCalled,
      revokeRole: notCalled,
      setAttributes: notCalled,
    },
    can: notCalled,
    explain: notCalled,
    stats: {
      get() {
        return {}
      },
      reset() {},
    },
  }
}

/** How a concrete `Engine` actually surfaces its mode: a private `_mode` field. */
function engineInMode(mode: 'development' | 'production'): IamIDevtoolsEngine {
  return Object.assign(baseEngine(), { _mode: mode })
}

const original = process.env.NODE_ENV

afterEach(() => {
  process.env.NODE_ENV = original
})

// `NODE_ENV=development` must not override a production engine: the panels write with no auth of their own.
describe('devtools guard: a production engine is an absolute block', () => {
  it('blocks a production engine even under NODE_ENV=development', () => {
    process.env.NODE_ENV = 'development'
    expect(isDevtoolsAllowed(engineInMode('production'))).toBe(false)
  })

  it('blocks a production engine under NODE_ENV=test', () => {
    process.env.NODE_ENV = 'test'
    expect(isDevtoolsAllowed(engineInMode('production'))).toBe(false)
  })

  it('blocks a production engine with no NODE_ENV at all', () => {
    process.env.NODE_ENV = undefined
    expect(isDevtoolsAllowed(engineInMode('production'))).toBe(false)
  })

  it('reads the mode from a public `mode` field too', () => {
    process.env.NODE_ENV = 'development'
    expect(isDevtoolsAllowed(Object.assign(baseEngine(), { mode: 'production' }))).toBe(false)
  })

  it('reads the mode from `config.mode` too', () => {
    process.env.NODE_ENV = 'development'
    expect(isDevtoolsAllowed(Object.assign(baseEngine(), { config: { mode: 'production' } }))).toBe(false)
  })

  it('blocks a production engine, which is what the two mount sites negate', () => {
    process.env.NODE_ENV = 'development'
    expect(isDevtoolsAllowed(engineInMode('production'))).toBe(false)
  })
})

describe('devtools guard: the signals that still allow', () => {
  it('allows a development engine with no NODE_ENV', () => {
    process.env.NODE_ENV = undefined
    expect(isDevtoolsAllowed(engineInMode('development'))).toBe(true)
  })

  it('allows a development engine under NODE_ENV=development', () => {
    process.env.NODE_ENV = 'development'
    expect(isDevtoolsAllowed(engineInMode('development'))).toBe(true)
  })

  it('allows an engine of unknown mode under NODE_ENV=development', () => {
    process.env.NODE_ENV = 'development'
    expect(isDevtoolsAllowed(baseEngine())).toBe(true)
  })

  it('still blocks an engine of unknown mode with no NODE_ENV', () => {
    process.env.NODE_ENV = undefined
    expect(isDevtoolsAllowed(baseEngine())).toBe(false)
  })

  it('still blocks a development engine under NODE_ENV=production', () => {
    process.env.NODE_ENV = 'production'
    expect(isDevtoolsAllowed(engineInMode('development'))).toBe(false)
  })
})

// A browser has no `process`. An app's bundler writes its `NODE_ENV` over the text `process.env.NODE_ENV` instead.
describe('devtools guard: in a browser bundle', () => {
  /** The guard as a bundler emits it, run where there is no `process`. */
  async function bundledGuard(nodeEnv: string): Promise<typeof isDevtoolsAllowed> {
    const [bundle] = await build({
      clean: false,
      config: false,
      define: { 'process.env.NODE_ENV': JSON.stringify(nodeEnv) },
      dts: false,
      entry: fileURLToPath(new URL('../lib/guard.ts', import.meta.url)),
      format: 'iife',
      globalName: 'guard',
      logLevel: 'silent',
      platform: 'browser',
      write: false,
    })
    const chunk = bundle?.chunks[0]
    if (chunk?.type !== 'chunk') throw new Error('the guard was not bundled')
    return runInNewContext(`${chunk.code}\nguard.isDevtoolsAllowed`, {})
  }

  it('blocks a development engine in a production build', async () => {
    const isAllowed = await bundledGuard('production')
    expect(isAllowed(engineInMode('development'))).toBe(false)
  })

  it('allows an engine of unknown mode in a development build', async () => {
    const isAllowed = await bundledGuard('development')
    expect(isAllowed(baseEngine())).toBe(true)
    expect(isAllowed(engineInMode('production'))).toBe(false)
  })
})
