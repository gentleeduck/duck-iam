import { readFileSync } from 'node:fs'
import { glob } from 'node:fs/promises'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { IAM_UNKNOWN_ACTION, IAM_UNKNOWN_RESOURCE } from '../server/generic'

// Pins doc prose to the code it describes, so drift fails a test instead of shipping.

const PKG = join(import.meta.dirname, '../..')
const REPO = join(PKG, '../..')

function read(...parts: string[]): string {
  return readFileSync(join(REPO, ...parts), 'utf8')
}

async function sourceFiles(): Promise<string[]> {
  const out: string[] = []
  for await (const f of glob('**/*.ts?(x)', { cwd: join(PKG, 'src') })) {
    if (!f.includes('__tests__')) out.push(f)
  }
  return out.sort()
}

describe('JSDoc names third-party frameworks correctly', () => {
  // `IamHono.IOptions` is real API; a bare `IamHono` in prose should be the framework name.
  it('no bare Iam-prefixed framework name outside a namespace declaration', async () => {
    const bad: string[] = []
    for (const rel of await sourceFiles()) {
      const lines = readFileSync(join(PKG, 'src', rel), 'utf8').split('\n')
      for (const [i, line] of lines.entries()) {
        if (line.includes('export namespace')) continue
        // A bare framework name: not followed by `.` (a qualified type
        // reference) and not the head of a longer identifier.
        for (const m of line.matchAll(/\bIam(Hono|Express|Nest|Next)\b(?!\.)/g)) {
          bad.push(`src/${rel}:${i + 1} ${m[0]}`)
        }
      }
    }
    expect(bad).toEqual([])
  })

  it('the Hono admin-router example imports the real Hono class', () => {
    const src = readFileSync(join(PKG, 'src/server/hono/index.ts'), 'utf8')
    expect(src).toContain("import { Hono } from 'hono'")
    expect(src).toContain('const admin = new Hono()')
  })

  it('the scanner is not silently matching nothing', async () => {
    const files = await sourceFiles()
    expect(files.length).toBeGreaterThan(50)
    // The namespaces themselves still exist - proof the exclusion is load-bearing.
    const hono = readFileSync(join(PKG, 'src/server/hono/index.ts'), 'utf8')
    expect(hono).toContain('export namespace IamHono')
    expect(hono).toContain('IamHono.IOptions')
  })
})

describe('documented shapes match the code', () => {
  // Nothing emits a `scope:role` composite, so the `@example` must not show one.
  it('scopedRolesApplied is documented as plain role IDs', () => {
    const types = readFileSync(join(PKG, 'src/core/explain/explain.types.ts'), 'utf8')
    expect(types).not.toContain("'org-a:admin'")
    const engine = readFileSync(join(PKG, 'src/core/engine/engine.ts'), 'utf8')
    // The derivation the doc now describes.
    expect(engine).toContain(
      'const scopedRolesApplied = enrichedSubject.roles.filter((r) => !originalRoles.includes(r))',
    )
  })

  it('preload() is documented as building the compiled table in both modes', () => {
    const engine = readFileSync(join(PKG, 'src/core/engine/engine.ts'), 'utf8')
    // The behaviour...
    expect(engine).toContain('loadForChecks: () => this._loadForChecks()')
    // ...and the docs for it, in both places a reader looks.
    const jsdoc = engine.slice(0, engine.indexOf('async preload('))
    expect(jsdoc.slice(-1400)).toContain('compiled permission table')
    const faq = read('packages/duck-iam/FAQ.md')
    expect(faq).toContain('It also builds the compiled permission table - in both modes')
    expect(faq).toMatch(/Any\s+number of roles compiles/)
  })

  // `authorize()` loads no subject, but it closes the one it is given over `inherits`, from the role list it reads.
  it('no doc says authorize() takes the subject it is given as it is', async () => {
    const engine = readFileSync(join(PKG, 'src/core/engine/engine.ts'), 'utf8')
    expect(engine).toMatch(
      /if \(caller === 'authorize'\) \{\s+req = this\._closedGiven\(req, cachedRoles\(this\._loaderDeps\(\)\)/,
    )
    const stale = ['skips subject resolution entirely', 'because you already handed it a resolved subject']
    const bad: string[] = []
    for await (const doc of glob('docs/duck-iam-docs/content/docs/**/*.mdx', { cwd: REPO })) {
      const text = read(doc)
      for (const phrase of stale) if (text.includes(phrase)) bad.push(`${doc}: ${phrase}`)
    }
    expect(bad).toEqual([])
  })

  // The scope test `rolesToPolicy` builds compares a `$` scope as text, so the page on `$` names that exception.
  it('the page on `$` references names the one value the engine compares as written', () => {
    const conditions = readFileSync(join(PKG, 'src/core/conditions/conditions.libs.ts'), 'utf8')
    expect(conditions).toContain('export function literalCondition(')
    const page = read('docs/duck-iam-docs/content/docs/advanced/config/dollar-paths.mdx')
    expect(page).toContain('`literalCondition`')
  })

  it('IResource.attributes is still required, so no doc may omit it', () => {
    const request = readFileSync(join(PKG, 'src/core/types/request.ts'), 'utf8')
    // Not `attributes?:` - if this ever becomes optional the docs below are
    // free to drop it and this whole block should go.
    expect(request).toMatch(/readonly attributes: Readonly<IamPrimitives\.Attributes>/)

    const bad: string[] = []
    for (const doc of ['guides/duck-iam-setup.md', 'packages/duck-iam/README.md', 'packages/duck-iam/FAQ.md']) {
      const text = read(doc)
      for (const [i, line] of text.split('\n').entries()) {
        // A single-line resource literal with no `attributes` key.
        if (/\{\s*type: '[a-z]+'(,\s*id: [^,}]+)?\s*\}/.test(line) && !line.includes('attributes')) {
          bad.push(`${doc}:${i + 1} ${line.trim()}`)
        }
      }
    }
    expect(bad).toEqual([])
  })
})

describe('counts and cross-references stay true', () => {
  it('the README bench claim matches its own comparison table', () => {
    const readme = read('packages/duck-iam/README.md')
    const m = /Benchmarked against (\d+) other JS authorization libraries/.exec(readme)
    expect(m).not.toBeNull()

    const table = readme.slice(readme.indexOf('**Rule-matching only**'))
    const rows = [...table.slice(0, table.indexOf('\n\n**')).matchAll(/^\| ([^|]+?) \| ~[\d.]+[MK] \|/gm)]
    const competitors = rows.map((r) => r[1] ?? '').filter((n) => !n.includes('@gentleduck/iam'))
    expect(Number(m?.[1])).toBe(competitors.length)
  })

  it('the README does not describe development mode as interpreter-only', () => {
    const readme = read('packages/duck-iam/README.md')
    // The old development row of the mode table.
    expect(readme).not.toContain("`mode: 'development'` (interpreter)")
    // What replaced it.
    expect(readme).toContain('runs the same compiled table for the verdict')
  })

  // 6.0.0 removed the limit and everything named here. The changelogs are history, so they keep the names.
  it('no doc describes a limit on the number of roles, or names something that is gone', async () => {
    const gone =
      /\b32[-\s]+roles?\b|33rd\s+role|role[-\s]limit|32-bit\s+(?:grant\s+)?mask|IAM_ROLE_LIMIT_EXCEEDED|IAM_MAX_COMPILED_ROLES|\.compiledTable\b|compiledTable\?|evaluateFast|rbacResidual|maskFromRoles|roleMask|falls?\s+back\s+to\s+the\s+interpreter|interpreter\s+fallback/gi
    const docs = [
      'README.md',
      'guides/duck-iam-setup.md',
      'skills/duck-iam/**/*.md',
      'packages/duck-iam/*.md',
      'packages/duck-iam/docs/**/*.md',
      'docs/duck-iam-docs/content/docs/**/*.mdx',
    ]
    const found: string[] = []
    let count = 0
    for await (const doc of glob(docs, { cwd: REPO })) {
      // Changelogs and the dated performance audit keep the names they were written with.
      if (/changelog\.mdx?$|ARCHITECTURE-PERF\.md$/i.test(doc)) continue
      count++
      const text = read(doc)
      // So does the rewrite's design, up to where it says what shipped.
      const from = text.indexOf('### What actually shipped')
      for (const m of text.matchAll(gone)) {
        if (m.index > from) found.push(`${doc}:${text.slice(0, m.index).split('\n').length} ${m[0]}`)
      }
    }
    expect(count).toBeGreaterThan(100)
    expect(found.sort()).toEqual([])
  })

  // `SCALING.md` lives only under the gitignored `tmp/`.
  it('the changelog cites no file that is not in the repo', () => {
    const changelog = read('packages/duck-iam/CHANGELOG.md')
    expect(changelog).not.toContain('SCALING.md')
  })

  // Some 5.0.0 names were removed outright, so prefixing imports alone does not upgrade.
  it('the 5.0.0 entry documents the removals, not just the renames', () => {
    const changelog = read('packages/duck-iam/CHANGELOG.md')
    const entry = changelog.slice(changelog.indexOf('## 5.0.0'), changelog.indexOf('## 4.0.0'))
    expect(entry).toContain('It is not a pure prefix rename')
    expect(entry).toContain('Removed, not renamed')
    for (const gone of ['createTypedAuthorize', 'PermissionMap', 'DefaultContext', 'validateRoles']) {
      expect(entry).toContain(gone)
    }
  })

  // Undocumented helpers get hand-rolled, and a hand-rolled `getAction` / `getResource` is bypassable.
  it('every request-derivation helper is documented', () => {
    // apps/duck-iam-docs was retired before this test existed; docs/reference/server.md is
    // the real, current source a developer integrating a new framework actually reads.
    const docs = read('packages/duck-iam/docs/reference/server.md')
    const mentioned = new Set([...docs.matchAll(/`([A-Za-z_][\w]*)`/g)].map((m) => m[1]))
    for (const name of [
      'IAM_UNKNOWN_ACTION',
      'IAM_UNKNOWN_RESOURCE',
      'iamActionForMethod',
      'iamDefaultResource',
      'iamNormalizePathname',
      'iamResourceIdOf',
    ]) {
      expect(mentioned, `${name} is not documented in docs/reference/server.md`).toContain(name)
    }
    // Checked on the imported values, not source text: the constants read their value from `shared/reserved.ts`.
    expect(IAM_UNKNOWN_ACTION).toBe('unknown')
    expect(IAM_UNKNOWN_RESOURCE).toBe('unknown')
  })

  it('the root README names the example app stack the example actually uses', () => {
    const row = read('README.md')
      .split('\n')
      .find((l) => l.includes('examples/blogduck') && l.includes('|'))
    expect(row).toBeDefined()
    expect(row).not.toContain('Prisma')
    expect(row).toContain('Drizzle')
    // Which is what the example imports.
    expect(read('examples/blogduck/packages/shared/src/access.ts')).toContain('IamDrizzleAdapter')
    expect(read('examples/blogduck/packages/shared/src/db.ts')).toContain('drizzle-orm/bun-sqlite')
  })
})

describe('the engine reference keeps up with the config type', () => {
  /** Top-level `readonly x?:` members of `IConfig`; nested object members sit deeper and are skipped. */
  function configOptionNames(): string[] {
    const src = readFileSync(join(PKG, 'src/core/engine/engine.types.ts'), 'utf8')
    const start = src.indexOf('export interface IConfig')
    expect(start, 'IConfig not found in engine.types.ts').toBeGreaterThan(-1)
    const body = src.slice(start)
    const members = body.slice(0, body.indexOf('\n  }'))
    return [...members.matchAll(/^ {4}readonly (\w+)\??:/gm)].flatMap((m) => (m[1] === undefined ? [] : [m[1]]))
  }

  it('every IConfig option has a row in the config table', () => {
    const docs = read('packages/duck-iam/docs/reference/core-engine.md')
    const names = configOptionNames()
    expect(names.length).toBeGreaterThan(10)
    expect(names.filter((n) => !docs.includes(`| \`${n}\` |`))).toEqual([])
  })

  it('every option the constructor range-checks is listed among what it refuses', () => {
    const engine = readFileSync(join(PKG, 'src/core/engine/engine.ts'), 'utf8')
    const docs = read('packages/duck-iam/docs/reference/core-engine.md')
    // A numeric-bound guard carries `constraint:`; an enum-membership guard carries `allowed:` instead —
    // that's what distinguishes a "range-checked" option from the rest of IAM_ENGINE_INVALID_CONFIG's callers.
    const inlineRanged = [...engine.matchAll(/throwIamError\('IAM_ENGINE_INVALID_CONFIG',\s*\{([^}]*)\}\)/g)]
      .map((m) => m[1] ?? '')
      .filter((body) => body.includes('constraint:'))
      .flatMap((body) => {
        const field = body.match(/field: '(\w+)'/)
        return field?.[1] === undefined ? [] : [field[1]]
      })
    // Most numeric bounds share one call through `assertFiniteAtLeast('field', value, min, constraint)` instead.
    const sharedRanged = [...engine.matchAll(/assertFiniteAtLeast\('(\w+)'/g)].map((m) => m[1])
    const ranged = [...inlineRanged, ...sharedRanged]
    // The table words some rows as a pair (`maxPolicies` / `maxRoles`), so the name is what must appear in it.
    const table = docs.slice(docs.indexOf('| Condition | Throws |'))
    const refusals = table.slice(0, table.indexOf('\n\n'))
    expect(ranged).toContain('hookTimeoutMs')
    expect(ranged.filter((n) => !refusals.includes(`\`${n}\``))).toEqual([])
  })
})

describe('the server reference states the audit hook timing the code has', () => {
  it('does not claim the hook can never block', () => {
    const docs = read('packages/duck-iam/docs/reference/server.md')
    expect(docs).not.toMatch(/can never block/)
    expect(docs).not.toMatch(/\*\*fire-and-forget\*\*/)
  })

  it('says the returned promise is not awaited and that synchronous work still delays the response', () => {
    const docs = read('packages/duck-iam/docs/reference/server.md')
    expect(docs).toMatch(/not awaited/)
    expect(docs).toMatch(/[Ss]ynchronous work does/)
  })

  it('the helper it describes still does not await the hook', () => {
    const src = readFileSync(join(PKG, 'src/server/generic/index.ts'), 'utf8')
    const fire = src.slice(src.indexOf('export function iamFireAdminMutation'))
    expect(fire.slice(0, fire.indexOf('\n}'))).not.toMatch(/await hook|await opts/)
  })
})

// SECURITY: the Hono middleware reads the path below its mount point, except where Hono registers two shapes alike, as
// `app.use('/api/*', mw)` before `app.all('/api/*', proxy)` and `app.all('/api/*', mw, proxy)`. A reader who stops at
// the Setup step or the IDE hover, which state the reading, wrote a deny on `admin` that never fired in front of a
// proxy.
describe('the Hono docs name the shapes Hono registers alike wherever they state the mount-point reading', () => {
  const LIMITS = '#shapes-hono-registers-alike'
  const honoPage = read('docs/duck-iam-docs/content/docs/integrations/server/hono.mdx')
  const limits = honoPage.slice(honoPage.indexOf('#### Shapes Hono registers alike'))

  it('the Setup step names the guard in front of a proxy, the way out and where the shapes are listed', () => {
    const setup = honoPage.slice(honoPage.indexOf('<Step>Mount a gate</Step>'), honoPage.indexOf('</Steps>'))
    expect(setup).toContain("app.all('/api/*', proxy)")
    expect(setup).toContain("app.route('/api', new Hono().use('*', ")
    expect(setup).toContain(`(${LIMITS})`)
    // The heading the link names.
    expect(honoPage).toContain('\n#### Shapes Hono registers alike\n')
  })

  it("the middleware's JSDoc, which the IDE and the API pages show, names them too", () => {
    const src = readFileSync(join(PKG, 'src/server/hono/index.ts'), 'utf8')
    const at = src.indexOf('export function iamAccessMiddleware')
    const jsdoc = src.slice(src.lastIndexOf('/**', at), at)
    expect(jsdoc).toContain("app.all('/api/*', proxy)")
    expect(jsdoc).toContain("app.route('/api', new Hono().use('*', mw))")
    expect(jsdoc).toContain('"Shapes Hono registers alike"')
  })

  it('the server overview links them from the row that states the reading', () => {
    const row = read('docs/duck-iam-docs/content/docs/integrations/server/index.mdx')
      .split('\n')
      .find((line) => line.startsWith('| resource type |'))
    expect(row).toContain(`(/duck-iam/integrations/server/hono${LIMITS})`)
  })

  // Which routes follow is read for each request, so a limit reaches every request a later route matches, or misses.
  it('the Hono page names the later routes that widen each shape', () => {
    expect(limits).toContain("app.get('/files/:name', ")
    expect(limits).toContain('DELETE /api/admin/1')
    expect(limits).toContain("app.get('/orgs/acme/posts', ")
  })

  it('the reference points at the shapes it lists rather than counting them', () => {
    const docs = read('packages/duck-iam/docs/reference/server.md')
    const row = docs.split('\n').find((line) => line.startsWith('| Express, hono and Nest derive the identical'))
    expect(row).toContain('§4')
    expect(row).not.toMatch(/\b(?:One|Two|Three|Four) hono shapes?\b/i)
  })
})
