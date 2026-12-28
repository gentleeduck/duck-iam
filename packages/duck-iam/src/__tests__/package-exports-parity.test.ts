import { existsSync, readFileSync } from 'node:fs'
import { glob } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { describe, expect, it } from 'vitest'

// A subpath reaches consumers only if it is in both `tsdown.config.ts` (built) and `package.json#exports`
// (importable). Tests import relatively, so a mismatch passes the suite and breaks consumers.

const ROOT = join(import.meta.dirname, '../..')

function exportSubpaths(): string[] {
  const pkg: unknown = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
  if (typeof pkg !== 'object' || pkg === null) throw new Error('package.json is not an object')
  const exports: unknown = Reflect.get(pkg, 'exports')
  if (typeof exports !== 'object' || exports === null) throw new Error('package.json has no exports map')
  return Object.keys(exports)
}

/** `'core/validate/index': 'src/core/validate/index.ts'` -> `['./core/validate', 'src/...']`. */
function buildEntries(): Array<{ source: string; subpath: string }> {
  const cfg = readFileSync(join(ROOT, 'tsdown.config.ts'), 'utf8')
  const entryBlock = cfg.slice(cfg.indexOf('entry: {'), cfg.indexOf('external: ['))
  const out: Array<{ source: string; subpath: string }> = []
  for (const [, quotedName, bareName, source] of entryBlock.matchAll(/(?:'([^']+)'|(\w+)):\s*'(src\/[^']+)'/g)) {
    // `index: 'src/index.ts'` is the one unquoted key.
    const name = quotedName ?? bareName
    if (name === undefined || source === undefined) throw new Error('unparsed tsdown entry')
    const trimmed = name.endsWith('/index') ? name.slice(0, -'/index'.length) : name
    out.push({ source, subpath: trimmed === 'index' ? '.' : `./${trimmed}` })
  }
  return out
}

describe('every built module is importable, and every import is built', () => {
  it('finds entries in both files', () => {
    // Guard against an empty sweep passing vacuously.
    expect(buildEntries().length).toBeGreaterThan(20)
    expect(exportSubpaths().length).toBeGreaterThan(20)
  })

  it('exports every subpath the build emits', () => {
    const exported = new Set(exportSubpaths())
    const unreachable = buildEntries()
      .map((e) => e.subpath)
      .filter((s) => !exported.has(s))
    expect(unreachable).toEqual([])
  })

  it('builds every subpath the exports map advertises', () => {
    const built = new Set(buildEntries().map((e) => e.subpath))
    expect(exportSubpaths().filter((s) => !built.has(s))).toEqual([])
  })

  it('points every build entry at a file that exists', () => {
    expect(buildEntries().filter((e) => !existsSync(join(ROOT, e.source)))).toEqual([])
  })
})

// `src/core/**/index.ts` only re-exports. The entrypoint `index.ts` files elsewhere (`adapters/`, `server/`, ...)
// are tsdown entries and hold real code.
describe('core barrels re-export and nothing else', () => {
  async function coreBarrels(): Promise<string[]> {
    const out: string[] = []
    for await (const entry of glob('src/core/**/index.ts', { cwd: ROOT })) out.push(entry)
    return out
  }

  it('finds the barrels', async () => {
    expect((await coreBarrels()).length).toBeGreaterThan(10)
  })

  it('has no statement that is not a re-export', async () => {
    const offenders: string[] = []
    for (const file of await coreBarrels()) {
      const lines = readFileSync(join(ROOT, file), 'utf8').split('\n')
      let inBlockComment = false
      lines.forEach((raw, i) => {
        const line = raw.trim()
        if (inBlockComment) {
          if (line.includes('*/')) inBlockComment = false
          return
        }
        if (line === '' || line.startsWith('//') || line.startsWith('*')) return
        if (line.startsWith('/*')) {
          if (!line.includes('*/')) inBlockComment = true
          return
        }
        // A re-export is either a whole `export ... from '...'` statement or a
        // line inside one - a named-export list spans several lines.
        if (line.startsWith('export') || line.startsWith("} from '") || /^[\w{}, ]+,?$/.test(line)) return
        offenders.push(`${file}:${i + 1}: ${line}`)
      })
    }
    expect(offenders).toEqual([])
  })

  it('declares no function or class', async () => {
    const offenders: string[] = []
    for (const file of await coreBarrels()) {
      const text = readFileSync(join(ROOT, file), 'utf8')
      if (/^\s*(export )?(async )?(function|class|interface) /m.test(text)) offenders.push(file)
    }
    expect(offenders).toEqual([])
  })
})

// `engines` lets in Node 18, 19 and 21, Node 20 before 20.19 and Node 22 before 22.12, where `require()` cannot load an
// ES module. Each CommonJS entry requires the runtime dependencies it uses, so every one of them must ship CommonJS.
// uuid 14 ships ES modules alone, and the three drizzle schema entries threw ERR_REQUIRE_ESM there.
describe('every runtime dependency loads with require() on the oldest Node that engines allows', () => {
  /** The conditions Node 18's `require()` matches. An `exports` object is read in its own key order. */
  const REQUIRE_CONDITIONS = new Set(['require', 'node', 'default'])

  function pick(target: unknown): string | undefined {
    if (typeof target === 'string') return target
    if (Array.isArray(target)) {
      for (const t of target) {
        const picked = pick(t)
        if (picked !== undefined) return picked
      }
      return undefined
    }
    if (typeof target !== 'object' || target === null) return undefined
    for (const [condition, value] of Object.entries(target)) {
      if (!REQUIRE_CONDITIONS.has(condition)) continue
      const picked = pick(value)
      if (picked !== undefined) return picked
    }
    return undefined
  }

  /** The file `require(name)` loads, as Node 18 picks it from the dependency's `package.json`. */
  function requireTarget(pkgDir: string): string | undefined {
    const pkg: unknown = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'))
    if (typeof pkg !== 'object' || pkg === null) return undefined
    const exports: unknown = Reflect.get(pkg, 'exports')
    if (exports === undefined) {
      const main: unknown = Reflect.get(pkg, 'main')
      return join(pkgDir, typeof main === 'string' ? main : 'index.js')
    }
    const root =
      typeof exports === 'object' && exports !== null && !Array.isArray(exports) && '.' in exports
        ? Reflect.get(exports, '.')
        : exports
    const picked = pick(root)
    return picked === undefined ? undefined : join(pkgDir, picked)
  }

  /** `.mjs`, or `.js` under a `package.json` whose `type` is `module`, is an ES module. */
  function isEsModule(file: string, pkgDir: string): boolean {
    if (file.endsWith('.mjs')) return true
    if (file.endsWith('.cjs')) return false
    for (let dir = dirname(file); dir.startsWith(pkgDir); dir = dirname(dir)) {
      const manifest = join(dir, 'package.json')
      if (existsSync(manifest)) return Reflect.get(JSON.parse(readFileSync(manifest, 'utf8')), 'type') === 'module'
    }
    return false
  }

  function runtimeDependencies(): string[] {
    const pkg: unknown = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
    const deps: unknown = typeof pkg === 'object' && pkg !== null ? Reflect.get(pkg, 'dependencies') : undefined
    return typeof deps === 'object' && deps !== null ? Object.keys(deps) : []
  }

  function installedDir(name: string): string {
    for (const dir of createRequire(join(ROOT, 'package.json')).resolve.paths(name) ?? []) {
      if (existsSync(join(dir, name, 'package.json'))) return join(dir, name)
    }
    throw new Error(`${name} is not installed`)
  }

  it('finds the runtime dependencies, so the check below can fail', () => {
    expect(runtimeDependencies()).toContain('@gentleduck/error')
  })

  it('requires CommonJS from each one', () => {
    const notCommonJs = runtimeDependencies().flatMap((name) => {
      const dir = installedDir(name)
      const target = requireTarget(dir)
      if (target === undefined) return [`${name}: exports no target for require()`]
      return isEsModule(target, dir) ? [`${name}: ${target.slice(dir.length + 1)} is an ES module`] : []
    })
    expect(notCommonJs).toEqual([])
  })
})

// `$onUpdate` first ships in drizzle-orm 0.30.5. Under it, importing any of the three dialect schemas throws, so an
// app on a release the range admits never starts.
describe('the drizzle-orm peer range admits only releases the shipped schemas load on', () => {
  const SCHEMAS = ['mysql/mysql.schema.ts', 'pg/pg.schema.ts', 'sqlite/sqlite.schema.ts']

  it('starts at 0.30.5 while a schema calls $onUpdate', () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as {
      peerDependencies: Record<string, string>
    }
    const usesOnUpdate = SCHEMAS.some((file) =>
      readFileSync(join(ROOT, 'src/adapters/drizzle', file), 'utf8').includes('.$onUpdate('),
    )
    expect(usesOnUpdate).toBe(true)
    expect(pkg.peerDependencies['drizzle-orm']).toBe('>=0.30.5')
  })
})
