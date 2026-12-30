import { readFileSync } from 'node:fs'
import { glob } from 'node:fs/promises'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { OPTIONAL_METHODS } from '../adapters/__compliance__/optional-support'
import { IamMemoryAdapter } from '../adapters/memory'
import { createIam, definePolicy, defineRole, defineRule, IamEngine } from '../core'
import type { AccessControl, IamPrimitives } from '../core/types'
import { validatePolicy } from '../core/validate'

type AccessPolicy = AccessControl.IPolicy<string, string, string>

import {
  IAM_UNKNOWN_ACTION,
  IAM_UNKNOWN_RESOURCE,
  iamDefaultCsrfCheck,
  iamNormalizePathname,
  iamPathIsAmbiguous,
} from '../server/generic'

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
      'const scopedRolesApplied = evaluated.subject.roles.filter((r) => !originalRoles.includes(r))',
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
    expect(engine).toContain('subject = closedSubject(deps, subject, allRoles)')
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

/** The docs a reader copies from, past and generated pages left out. */
const READER_DOCS = [
  'README.md',
  'guides/duck-iam-setup.md',
  'skills/duck-iam/**/*.md',
  'packages/duck-iam/*.md',
  'packages/duck-iam/docs/**/*.md',
  'docs/duck-iam-docs/content/docs/**/*.mdx',
  'examples/**/README.md',
]

async function readerDocs(): Promise<string[]> {
  const out: string[] = []
  for await (const doc of glob(READER_DOCS, { cwd: REPO })) {
    if (/changelog\.mdx?$|ARCHITECTURE-PERF\.md$|\/api\/generated\/|node_modules/i.test(doc)) continue
    out.push(doc)
  }
  return out.sort()
}

/** The lines of `text` inside code fences (`code: true`) or outside them. */
function fenced(text: string, code: boolean): string[] {
  const out: string[] = []
  let inside = false
  for (const line of text.split('\n')) {
    if (/^\s*```/.test(line)) inside = !inside
    else if (inside === code) out.push(line)
  }
  return out
}

/** Each fenced code block of `text`, as one string. */
function codeBlocks(text: string): string[] {
  const out: string[] = []
  let block: string[] | undefined
  for (const line of text.split('\n')) {
    if (!/^\s*```/.test(line)) block?.push(line)
    else if (block) {
      out.push(block.join('\n'))
      block = undefined
    } else block = []
  }
  return out
}

/** From `heading` to the next heading of its level or above. */
function sectionOf(text: string, heading: string): string {
  const start = text.indexOf(heading)
  expect(start, `${heading} not found`).toBeGreaterThan(-1)
  const level = heading.indexOf(' ')
  const end = text.slice(start + heading.length).search(new RegExp(`\\n#{1,${level}} `))
  return end === -1 ? text.slice(start) : text.slice(start, start + heading.length + end)
}

describe('the docs say what the admin CSRF check admits', () => {
  // The check admits `Sec-Fetch-Site: none` as well as `same-origin`: a request the user started from the address bar
  // or a bookmark, which no page sent. Two pages said it must be `same-origin`.
  it('every doc that names the Sec-Fetch-Site the check wants names each value it admits', async () => {
    const csrf = (site: string) => iamDefaultCsrfCheck({ headers: { 'sec-fetch-site': site }, method: 'GET' })
    const admitted = ['same-origin', 'same-site', 'cross-site', 'none'].filter(csrf)
    expect(admitted).toEqual(['same-origin', 'none'])
    const bad: string[] = []
    for (const doc of await readerDocs()) {
      for (const line of fenced(read(doc), false)) {
        if (!/Sec-Fetch-Site[^.]*must be `same-origin`/.test(line)) continue
        if (admitted.some((site) => !line.includes(`\`${site}\``))) bad.push(`${doc}: ${line.slice(0, 100)}`)
      }
    }
    expect(bad).toEqual([])
  })
})

describe('the docs say which request data is only a claim', () => {
  // A member of one org named that org in a header, and the gate allowed her on another org's record.
  it('no code sample takes the scope from a header the client sends', async () => {
    const bad: string[] = []
    const docs = await readerDocs()
    for (const doc of docs) {
      const lines = fenced(read(doc), true)
      for (const [i, line] of lines.entries()) {
        // A `getScope` body may go on over the lines indented below it.
        const indent = line.search(/\S/)
        let body = line
        for (const next of lines.slice(i + 1)) {
          if (next.trim() === '' || next.search(/\S/) <= indent) break
          body += `\n${next}`
        }
        const readsScope = /\bgetScope\b/.test(line) || /\bscope\s*[:=]/.test(line)
        if (
          (readsScope && /\bheaders?\b/i.test(body)) ||
          /['"]x-(org|tenant|team|workspace|company|account|scope)/i.test(line)
        )
          bad.push(`${doc}: ${line.trim()}`)
      }
    }
    expect(docs.length).toBeGreaterThan(100)
    expect(bad).toEqual([])
  })

  it('every page that shows a getScope says the scope is a claim the record must belong to', async () => {
    const shown: string[] = []
    const silent: string[] = []
    for (const doc of await readerDocs()) {
      const text = read(doc)
      if (!fenced(text, true).some((line) => /\bgetScope\s*:/.test(line))) continue
      shown.push(doc)
      const prose = fenced(text, false).join('\n')
      if (!/is only a claim/.test(prose) || !/must belong to/.test(prose)) silent.push(doc)
    }
    expect(shown).toContain('docs/duck-iam-docs/content/docs/server/express.mdx')
    expect(silent).toEqual([])
    // The framework pages send the reader there for the whole rule.
    const overview = sectionOf(
      read('docs/duck-iam-docs/content/docs/server/index.mdx'),
      '### Where the scope comes from',
    )
    expect(overview).toContain('must belong to the scope it is checked in')
  })

  // The option tables and the editor's hover text described `getScope` as reading the scope the request names, with no
  // word that such a scope is only a claim.
  it('every getScope row and comment that has the request name the scope calls it a claim', async () => {
    const bad: string[] = []
    for (const doc of await readerDocs()) {
      for (const line of fenced(read(doc), false)) {
        if (/^\|\s*`getScope`\s*\|/.test(line) && /\bnames\b/.test(line) && !/\bclaim\b/.test(line)) {
          bad.push(`${doc}: ${line.slice(0, 100)}`)
        }
      }
    }
    for (const file of ['express', 'hono', 'next'].map((f) => `packages/duck-iam/src/server/${f}/index.ts`)) {
      for (const m of read(file).matchAll(/\/\*\*((?:(?!\*\/)[\s\S])*)\*\/\s*getScope\?:/g)) {
        const comment = m[1] ?? ''
        if (/\bnames it\b/.test(comment) && !/\bclaim\b/.test(comment))
          bad.push(`${file}: ${comment.trim().slice(0, 100)}`)
      }
    }
    expect(bad).toEqual([])
  })

  // The trust-boundaries changeset says every `getScope` comment the editor shows warns that a scope the request names is
  // only a claim. Three said only "Determines the scope used for the access check".
  it('every getScope comment on every server says the scope the request names is only a claim', () => {
    const silent: string[] = []
    let seen = 0
    for (const file of ['express', 'hono', 'nest', 'next'].map((f) => `packages/duck-iam/src/server/${f}/index.ts`)) {
      for (const m of read(file).matchAll(/(\/\*\*(?:(?!\*\/)[\s\S])*\*\/)?\s*getScope\?:/g)) {
        seen++
        const comment = m[1] ?? ''
        if (!/SECURITY: a scope the request names[^]*is only a claim/.test(comment))
          silent.push(`${file}: ${comment.trim().slice(0, 80) || '(no comment)'}`)
      }
    }
    expect(seen).toBeGreaterThanOrEqual(7)
    expect(silent).toEqual([])
  })

  // The check saw a document in its own team, and a body that carried `teamId` then moved it into another team.
  it('no course sample writes the request body into a document whole', () => {
    const code = fenced(read('docs/duck-iam-docs/content/docs/course/chapter-6.mdx'), true).join('\n')
    expect(code).toMatch(/(create|update)Document\(/)
    expect(code).not.toMatch(/(create|update)Document\([^;]*(\.\.\.req\.body|await req\.json\(\)\s*\)|req\.body\s*\))/)
  })

  // With no org on the session the lookup ran as `{ orgId: undefined }`, which an ORM such as Prisma drops, so it found
  // a post of any org while the comment said a post of another org is not found.
  it('the overview sample looks nothing up when the session has no org', () => {
    const section = sectionOf(
      read('docs/duck-iam-docs/content/docs/server/index.mdx'),
      '### Where the scope comes from',
    )
    const code = fenced(section, true).join('\n')
    expect(code).not.toMatch(/posts\.find\(\{ orgId: orgOf\(req\)/)
    expect(code).toMatch(/orgId \? await posts\.find\(\{ orgId,/)
  })

  // With no rule on the attributes it loads, the guard allowed a post of another org, so only the handler's lookup held.
  it('every nested-route sample looks the post up inside the org in its handler as well', () => {
    for (const page of ['express', 'hono', 'next']) {
      const text = read(`docs/duck-iam-docs/content/docs/server/${page}.mdx`)
      const nested = codeBlocks(text).filter((code) => /orgs\/(:orgId|\[orgId\])\/posts/.test(code))
      expect(nested, `${page}: no nested-route sample`).not.toEqual([])
      for (const code of nested) {
        // Once in `getResourceAttributes`, once in the handler, which answers 404 when the post is not in the org.
        expect(code.match(/posts\.find\(\{ orgId/g)?.length ?? 0, page).toBeGreaterThanOrEqual(2)
        expect(code, page).toMatch(/404/)
      }
    }
  })

  // On APFS and NTFS `SECRET.txt` opens `secret.txt` under another id, so a deny on the one missed the other.
  it('the whole-path section says where one id per file holds, and keys rules on the real path elsewhere', () => {
    const section = sectionOf(
      read('docs/duck-iam-docs/content/docs/server/index.mdx'),
      '### My route matches a whole path',
    )
    expect(section).not.toContain('One id per file, however the path is written')
    expect(section).toMatch(/ignores? case/)
    expect(section).toMatch(/Unicode normali[sz]ation/)
    // Lower-casing the path misses what APFS folds: it opens `secret.txt` for the name written with a long s.
    expect(section).toContain('\u017fecret.txt')
    expect(fenced(section, true).join('\n')).toContain('realpathSync.native')

    const reference = sectionOf(read('packages/duck-iam/docs/reference/server.md'), '### 2.7')
    expect(reference).toMatch(/ignores? case/)
    expect(reference).toContain('realpathSync.native')
  })

  // realpath(3) asks the file system for each name on macOS and Windows only. On Linux it keeps the request's spelling,
  // so on a mount that folds case, such as a folder Docker mounts from a Mac, `SECRET.txt` kept an id of its own.
  it('the real-path remedy says Linux keeps the spelling of the request, and checks each name against its directory', () => {
    const section = sectionOf(
      read('docs/duck-iam-docs/content/docs/server/index.mdx'),
      '### My route matches a whole path',
    )
    const prose = fenced(section, false).join('\n')
    expect(prose).not.toContain('`fs.realpathSync.native` gives that path with each name spelled as the disk stores it')
    expect(prose).toMatch(/Linux[^.]*keeps each name as the request spelled it/)
    expect(prose).toMatch(/casefold/)
    expect(fenced(section, true).join('\n')).toContain('readdirSync')

    const reference = sectionOf(read('packages/duck-iam/docs/reference/server.md'), '### 2.7')
    expect(reference).toMatch(/Linux[^.]*keeps each name as the request spelled it/)
    expect(reference).toContain('readdirSync')
  })

  // A hard link is a second real path, so `hard.txt` kept an id of its own and the deny on `/secret.txt` missed it.
  it('the whole-path section does not promise one id for a hard link', () => {
    const section = sectionOf(
      read('docs/duck-iam-docs/content/docs/server/index.mdx'),
      '### My route matches a whole path',
    )
    const prose = fenced(section, false).join('\n')
    expect(prose).not.toMatch(/(^|\. )A link gets the id of the file it points to/m)
    expect(prose).toMatch(/A hard link is another real path/)
    expect(sectionOf(read('packages/duck-iam/docs/reference/server.md'), '### 2.7')).toMatch(/hard link/)
  })

  // Middleware runs before next.config rewrites, so `/dashboard` served the `/admin` page and its server actions.
  it('the Next page says a middleware rule sees the path before next.config rewrites', () => {
    const section = sectionOf(read('docs/duck-iam-docs/content/docs/server/next.mdx'), '### Which path a rule sees')
    expect(section).toMatch(/before the rewrites in `next\.config`/)
    expect(section).toMatch(/server actions/)
    expect(section).toContain('checkIamAccess')
    expect(section).toContain('matcher')

    const reference = read('packages/duck-iam/docs/reference/server.md')
    const start = reference.indexOf('0. The paths a rule may see')
    expect(start, 'step 0 of the middleware not found').toBeGreaterThan(-1)
    const step = reference.slice(start, reference.indexOf('\n1. ', start))
    expect(step).toMatch(/before the rewrites in `next\.config`/)
  })

  // The section opened with "the path your app routes on", which under a rewrite is the destination, not what a rule
  // sees. A route handler that a rewrite reaches was as open as the page, and the remedy named pages and actions only.
  it('the Next section says from its first line that a rule sees the path before rewrites, and covers route handlers', () => {
    const section = sectionOf(read('docs/duck-iam-docs/content/docs/server/next.mdx'), '### Which path a rule sees')
    expect(section).not.toContain('the path your app routes on')
    expect(section.split('\n\n')[1]).toMatch(/before any rewrite/)
    expect(section).toMatch(/route handler/)
    expect(section).toContain('withIamAccess')

    const reference = read('packages/duck-iam/docs/reference/server.md')
    const start = reference.indexOf('0. The paths a rule may see')
    expect(start, 'step 0 of the middleware not found').toBeGreaterThan(-1)
    const step = reference.slice(start, reference.indexOf('\n1. ', start))
    expect(step).not.toContain('the path Next routes on')
    expect(step).toMatch(/route handler/)
    expect(step).toContain('withIamAccess')
  })

  // Step 0 named the rewrites in next.config alone, though a NextResponse.rewrite() of the app's own after the check
  // leaves the page it serves as open, and it did not point at the Next page's warning, which gives the examples.
  it("step 0 of the reference says a rule sees the path before the app's own rewrite, and points at the warning", () => {
    const page = read('docs/duck-iam-docs/content/docs/server/next.mdx')
    expect(sectionOf(page, '### Which path a rule sees')).toContain('title="A rule sees the path before the rewrites"')

    const reference = read('packages/duck-iam/docs/reference/server.md')
    const start = reference.indexOf('0. The paths a rule may see')
    expect(start, 'step 0 of the middleware not found').toBeGreaterThan(-1)
    const step = reference.slice(start, reference.indexOf('\n1. ', start))
    expect(step).toMatch(/before a `NextResponse\.rewrite\(\)` of the app's own/)
    expect(step).toContain('"A rule sees the path before the rewrites"')
    expect(step).toContain('(https://gentleduck.org/duck-iam/server/next#which-path-a-rule-sees)')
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
  const honoPage = read('docs/duck-iam-docs/content/docs/server/hono.mdx')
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
    const row = read('docs/duck-iam-docs/content/docs/server/index.mdx')
      .split('\n')
      .find((line) => line.startsWith('| resource type |'))
    expect(row).toContain(`(/duck-iam/server/hono${LIMITS})`)
  })

  // Which routes follow is read for each request, so a limit reaches every request a later route matches, or misses.
  it('the Hono page names the later routes that widen each shape', () => {
    expect(limits).toContain("app.get('/files/:name', ")
    expect(limits).toContain('DELETE /api/admin/1')
    expect(limits).toContain("app.use('/api/*', mw, logger)")
    expect(limits).toContain("app.get('/api/*', spa)")
    expect(limits).toContain("app.get('/orgs/acme/posts', ")
  })

  it('the reference points at the shapes it lists rather than counting them', () => {
    const docs = read('packages/duck-iam/docs/reference/server.md')
    const row = docs.split('\n').find((line) => line.startsWith('| Express, hono and Nest derive the identical'))
    expect(row).toContain('§4')
    expect(row).not.toMatch(/\b(?:One|Two|Three|Four) hono shapes?\b/i)
  })
})

// SECURITY: the generic page's Fastify hook cut `request.url` at its `?` and below `request.server.prefix`. An
// absolute-form target, a `#`, a `;`, an empty prefix parameter, a letter case Fastify ignores, or a route in a plugin
// of its own had the check name another type or id than the route served, and a deny on `admin` never fired.
describe('the Fastify hook on the generic page reads the route Fastify matched', () => {
  const page = read('docs/duck-iam-docs/content/docs/server/generic.mdx')

  it('takes the type and the id from the registered pattern, below the prefix of the instance it is added on', () => {
    const hook = codeBlocks(page).find((code) => code.includes('function iamFastifyGate'))
    expect(hook, 'no Fastify hook sample').toBeDefined()
    expect(hook).toContain('request.routeOptions.url')
    expect(hook).toContain('instance.prefix')
    expect(hook).not.toMatch(/request\.url\b|request\.server\.prefix/)
    expect(hook).toContain("api.addHook('preHandler', iamFastifyGate(api))")
  })

  it('says to add the hook inside each plugin that is a mount point', () => {
    const prose = fenced(sectionOf(page, '## Gate a request'), false).join('\n')
    expect(prose).toMatch(/inside each plugin that is a mount point/)
    expect(prose).toMatch(/`request\.server` is the plugin that holds the route/)
  })
})

// SECURITY: the Hono admin sample compared the header with `=== ADMIN_TOKEN`. Unset, the token matched every request
// that sent no header, and empty, an empty header, so anyone could write policies.
describe('the admin token samples check the token at startup', () => {
  it('no sample compares a header with a token through ===, and the Hono sample refuses a short token', async () => {
    const bad: string[] = []
    for (const doc of await readerDocs()) {
      for (const line of fenced(read(doc), true)) {
        if (/header\([^)]*\)\s*[!=]==|[!=]==\s*\w*TOKEN\b/.test(line)) bad.push(`${doc}: ${line.trim()}`)
      }
    }
    expect(bad).toEqual([])
    const sample = codeBlocks(read('docs/duck-iam-docs/content/docs/server/hono.mdx')).find((code) =>
      code.includes('iamBindAdminRouter(admin, engine, {'),
    )
    expect(sample).toMatch(/if \(ADMIN_TOKEN\.length < \d+\) throw/)
    expect(sample).toContain('timingSafeEqual(sent, ADMIN_TOKEN)')
  })
})

// SECURITY: the Nest page said an inherited decorator decides an overriding handler's request. An override is a new
// function with no metadata, so one that repeats its route decorator and leaves out @IamAuthorize ran unchecked.
describe('the Nest docs say an override needs its own @IamAuthorize', () => {
  it('no doc says the base class decorator decides an override, and the page says to repeat it', () => {
    const page = read('docs/duck-iam-docs/content/docs/server/nest.mdx')
    const reference = read('packages/duck-iam/docs/reference/server.md')
    for (const text of [page, reference]) {
      expect(text).not.toMatch(/inherited (decorator|`__accessMeta`) (therefore )?decides/)
      expect(text).toMatch(/override[^.]*\. [^.]*own `@IamAuthorize`|unless it (carries|has) its own `@IamAuthorize`/)
    }
    expect(sectionOf(page, '## Gotchas')).toMatch(/Give every override [^.]*its own `@IamAuthorize`/)
  })
})

// SECURITY: nest.mdx's guard options read the id from `postId` alone, in the one guard the page registers with
// APP_GUARD. Every `/posts/:id` route was then checked with no id, and a deny on one post never fired. Reading
// `postId` first then checked a comment on `posts/:postId/comments/:id` as its parent post.
describe('the Nest guard options read the id every route names', () => {
  it('the options sample reads the innermost id first, and the page says the options apply to every route', () => {
    const page = read('docs/duck-iam-docs/content/docs/server/nest.mdx')
    const sample = codeBlocks(page).find((code) => code.includes('\nconst canActivate = iamNestAccessGuard(engine, {'))
    expect(sample).toContain('iamResourceIdOf(req.params?.id ?? req.params?.postId)')
    expect(page).toContain('These options apply to every route the guard checks.')
  })
})

// Nest's HttpException keeps its status in getStatus(), not in statusCode, so the page's admin filter answered a
// throttler's 429 with 500, and bound globally also the guard's 403 and every 404.
describe('the Nest admin exception filter keeps the status of an HttpException', () => {
  it('reads getStatus() before statusCode', () => {
    const page = read('docs/duck-iam-docs/content/docs/server/nest.mdx')
    const filter = codeBlocks(page).find((code) => code.includes('class IamAdminExceptionFilter')) ?? ''
    const httpAt = filter.indexOf('if (err instanceof HttpException) return response.status(err.getStatus())')
    expect(httpAt).toBeGreaterThan(-1)
    expect(httpAt).toBeLessThan(filter.indexOf('err.statusCode === undefined'))
  })
})

// The cookbook's shadow-test route read `req.user.id` with no check. On Express 4 one request with no session threw in
// the async handler, which Express 4 does not catch, and the process stopped.
describe('the cookbook shadow-test route answers 401 before it reads the session', () => {
  it('reads req.user?.id and refuses a missing one before either check', () => {
    const page = read('docs/duck-iam-docs/content/docs/guides/cookbook.mdx')
    const route = codeBlocks(page).find((code) => code.includes('const shadowAdapter')) ?? ''
    expect(route).not.toMatch(/req\.user\.id/)
    const refusedAt = route.indexOf('res.status(401)')
    expect(refusedAt).toBeGreaterThan(-1)
    expect(refusedAt).toBeLessThan(route.indexOf('engine.can('))
  })
})

// The suspension recipe, titled "regardless of role", denied only create, update and delete, so a suspended admin
// could still export, approve and manage.
describe('the cookbook suspension recipe denies every action', () => {
  it('denies on every action of every type, and names the cost of a read-only ban', () => {
    const page = read('docs/duck-iam-docs/content/docs/guides/cookbook.mdx')
    const recipe = codeBlocks(page).find((code) => code.includes("definePolicy('suspension')")) ?? ''
    expect(recipe).toContain("r.deny().on('*').of('*')")
    expect(sectionOf(page, '## Deny a suspended subject regardless of role')).toMatch(
      /An action you add to the config later then stays open/,
    )
  })
})

// The hooks page and the IHooks example read the hour with getHours(), in the server's zone, and the cookbook with
// getUTCHours(). On a server in New York, 20:30 in Berlin passed a 09:00 to 18:00 rule as 14.
describe('the business-hours samples read the hour on a named clock', () => {
  it('no sample passes the hour of the server zone or of UTC as environment.hour', async () => {
    const bad: string[] = []
    for (const doc of await readerDocs()) {
      for (const line of fenced(read(doc), true)) {
        if (/hour:\s*new Date\(\)\.get(UTC)?Hours\(\)/.test(line)) bad.push(`${doc}: ${line.trim()}`)
      }
    }
    for (const line of read('packages/duck-iam/src/core/engine/engine.types.ts').split('\n')) {
      if (/hour:\s*new Date\(\)\.get(UTC)?Hours\(\)/.test(line)) bad.push(`engine.types.ts: ${line.trim()}`)
    }
    expect(bad).toEqual([])
    const hooks = read('docs/duck-iam-docs/content/docs/advanced/engine/hooks.mdx')
    expect(hooks).toContain('The engine knows no time zone.')
    expect(hooks).toContain("hourCycle: 'h23'")
  })
})

// The four-eyes sample allowed the owner to approve when a guard passed no attributes, since neq is true on a
// missing field, and the server pages said a rule on resource.attributes cannot fire without them.
describe('a negated condition fires on a missing attribute', () => {
  it('the four-eyes sample requires ownerId before its neq', () => {
    const page = read('docs/duck-iam-docs/content/docs/core/policies/dollar-variables.mdx')
    const line = page.split('\n').find((l) => l.includes("resourceAttr('ownerId', 'neq', '$subject.id')")) ?? ''
    expect(line).toContain("w.exists('resource.attributes.ownerId').resourceAttr('ownerId', 'neq', '$subject.id')")
  })

  it('no page or server comment says a rule on resource.attributes, scope or resource.id cannot fire', () => {
    const files = [
      'docs/duck-iam-docs/content/docs/server/express.mdx',
      'docs/duck-iam-docs/content/docs/server/generic.mdx',
      'docs/duck-iam-docs/content/docs/server/hono.mdx',
      'docs/duck-iam-docs/content/docs/server/index.mdx',
      'docs/duck-iam-docs/content/docs/server/nest.mdx',
      'docs/duck-iam-docs/content/docs/server/next.mdx',
      'docs/duck-iam-docs/content/docs/client/permission-map.mdx',
      'docs/duck-iam-docs/content/docs/advanced/engine/methods.mdx',
      'docs/duck-iam-docs/content/docs/course/chapter-4.mdx',
      'packages/duck-iam/docs/reference/server.md',
      'packages/duck-iam/src/server/express/index.ts',
      'packages/duck-iam/src/server/generic/index.ts',
      'packages/duck-iam/src/server/hono/index.ts',
      'packages/duck-iam/src/server/nest/index.ts',
      'packages/duck-iam/src/server/next/index.ts',
      'packages/duck-iam/src/core/types/client.ts',
    ]
    const bad = files.filter((f) => /cannot\s+(\*\s+)?fire/.test(read(f)))
    expect(bad).toEqual([])
    expect(read('docs/duck-iam-docs/content/docs/server/express.mdx')).toContain(
      'A negated one (`neq`, `nin`, `not_contains`, `not_exists`) is true on a missing field',
    )
  })
})

// The SSR pages said the map needs no special transport or serialiser. Its keys carry ids and scopes users may
// choose, and JSON.stringify leaves `</script>` in them, so a map written into a script tag ran script.
describe('the SSR samples write the permission map escaped for HTML', () => {
  it('shows an escaping serialiser and drops the no-serialiser claim', () => {
    const vanilla = read('docs/duck-iam-docs/content/docs/client/vanilla.mdx')
    const writer = codeBlocks(vanilla).find((code) => code.includes('const htmlSafeJson')) ?? ''
    for (const escape of ["replace(/</g, '\\\\u003c')", "replace(/>/g, '\\\\u003e')", "replace(/&/g, '\\\\u0026')"]) {
      expect(writer).toContain(escape)
    }
    expect(writer).toContain('${htmlSafeJson(map)}</script>')
    expect(vanilla).not.toContain('needs no special transport')
    expect(read('docs/duck-iam-docs/content/docs/client/vue.mdx')).not.toContain('needs no custom serialiser')
    expect(read('docs/duck-iam-docs/content/docs/client/index.mdx')).toContain('JSON-safe is not HTML-safe.')
  })
})

// The impersonation sample asked the engine with attributes {}, so no policy could tell an admin target from any
// other, and the admin samples checked only the session's role, which under impersonation is the target's.
describe('impersonation samples name the target and refuse an acting session at the admin gate', () => {
  it('passes the target roles and allows only when they hold no admin role', () => {
    const page = read('docs/duck-iam-docs/content/docs/guides/auth-bridge.mdx')
    const call = codeBlocks(page).find((code) => code.includes('auth.flows.impersonate({')) ?? ''
    expect(call).toContain('attributes: { roles: await rolesHeldBy(targetId, operator.tenantId) }')
    expect(call).not.toContain('attributes: {} }')
    const policy = codeBlocks(page).find((code) => code.includes("definePolicy('impersonation')")) ?? ''
    expect(policy).toContain(".exists('resource.attributes.roles')")
    expect(policy).toContain(".check('resource.attributes.roles', 'not_contains', 'platform-admin')")
    expect(page).toContain('A gate that is not a rule sees none of this.')
  })

  // SECURITY: the impersonation allow was the only vote on a pair no role granted, so every signed-in user could act as
  // a member. The start was checked once, so a revoke, a ban in one org or a promoted target left the session running,
  // and an acting session that stepped itself up to AAL 2 passed both delete rules.
  it('grants impersonate to a support role, asks for it in the allow, and asks about the operator on each request', () => {
    const page = read('docs/duck-iam-docs/content/docs/guides/auth-bridge.mdx')
    expect(page).toContain("access.defineRole('support').grant('impersonate', 'user').build()")
    const policy = codeBlocks(page).find((code) => code.includes("definePolicy('impersonation')")) ?? ''
    expect(policy).toContain(".role('support')")
    const handler = codeBlocks(page).find((code) => code.includes("app.delete('/api/orgs/:orgId/posts/:id'")) ?? ''
    expect(handler).toContain('if (session.actingAs && !(await operatorMayAct(session, identity.id, post.orgId))) {')
    expect(handler).toContain('await auth.sessions.revokeByHash(session.id).orNull()')
    // The iam grants as stored, so a ban given through engine.admin applies, and a deny aimed at a role between a
    // scoped grant's role and one that declares another scope counts there, as it does for can().
    expect(handler).toContain('const iamGrants = await iamGrantsOf(identity.id)')
    expect(handler).not.toContain('getEffectiveRoles')
    const helper = codeBlocks(page).find((code) => code.includes('async function operatorMayAct(')) ?? ''
    expect(helper).toContain('auth.orgs.resolveMembership(scope, operatorId, ctx)')
    expect(helper).toMatch(/action: 'impersonate',[\s\S]*\n {4}scope,\n/)
    const highRisk = codeBlocks(page).find((code) => code.includes("definePolicy('high-risk')")) ?? ''
    expect(highRisk.match(/\.attr\('impersonating', 'eq', false\)/g)?.length).toBe(2)
  })

  it('every role-checking admin authorize refuses a session with actingAs', () => {
    const bad: string[] = []
    for (const page of ['express', 'nest', 'next']) {
      const text = read(`docs/duck-iam-docs/content/docs/server/${page}.mdx`)
      for (const line of text.split('\n')) {
        if (line.includes("role === 'platform-admin'") && !line.includes('actingAs'))
          bad.push(`${page}: ${line.trim()}`)
      }
    }
    expect(bad).toEqual([])
  })
})

// SKILL.md mounted the admin router with no authorize (it throws at mount), named cache calls the engine does not
// have, said check() returns a Decision on its production engines, and stacked a path-typed global middleware on
// guards for singular types, so the documented roles got 403. server.md's Hono sample stacked them the same way.
describe('the skill matches the 6.1.0 engine and server API', () => {
  const skill = read('skills/duck-iam/SKILL.md')

  it('mounts the admin router with an authorize that names the caller and refuses an acting session', () => {
    expect(skill).not.toContain('iamAdminRouter(engine)(')
    expect(skill).toContain('? { id: req.user.id }')
    expect(skill).toContain('!req.user.actingAs')
  })

  it('names the cache calls on engine.cache', () => {
    expect(skill).not.toMatch(/`engine\.invalidate(Subject|Policies|Roles)?\(/)
    expect(skill).toContain('`engine.cache.invalidateSubject(id)`')
  })

  it('says check() is a boolean in production and gives the testing engine development mode for explain()', () => {
    expect(skill).not.toContain('-- returns `Decision` (includes')
    expect(skill).toContain('returns `boolean` in production mode (the default)')
    const testing = codeBlocks(skill).find((code) => code.includes("describe('authorization'")) ?? ''
    expect(testing).toContain("mode: 'development'")
  })

  it('does not stack a whole-app middleware on guards that name a singular type', () => {
    expect(skill).not.toMatch(/app\.use\(iamAccessMiddleware\(|app\.use\('\*', iamAccessMiddleware\(/)
    // server.md's Express sample labels its two gates A) and B) Or; its Hono sample mounted both on every path.
    expect(read('packages/duck-iam/docs/reference/server.md')).not.toContain(
      "app.use('*', iamAccessMiddleware(engine))",
    )
  })
})

// server.md's billing rule fixed `action: 'read'`, so a reader passed with POST and DELETE, server actions included,
// and fixed `scope: 'org'`, one scope for every org, so a per-org grant never applied.
describe("server.md's Next billing rule checks the method and the org the path names", () => {
  it('has no fixed action or scope and takes the org with getScope', () => {
    const text = read('packages/duck-iam/docs/reference/server.md')
    const block = codeBlocks(text).find((code) => code.includes('const mw = createIamNextMiddleware(engine, {')) ?? ''
    const rule = block.split('\n').find((line) => line.includes("resource: 'billing'")) ?? ''
    expect(rule).not.toContain('action:')
    expect(rule).not.toContain('scope:')
    expect(block).toContain('getScope: (req) =>')
    expect(text).toContain("A rule's fixed `action` is used for every method under its pattern.")
  })
})

// A gate in front of another server checks the path as its own framework reads it. Behind the Hono proxy sample an
// Express upstream served /api/Admin/1 and a Fastify one /api/admin;x, both past a deny on admin, and a Next rewrite
// to an outside Express server let /api/Admin/1 past an /api/admin rule.
describe('a gate in front of another server says the server behind must read the path the same way', () => {
  it('the Hono page refuses a type or id the upstream could read apart', () => {
    const page = read('docs/duck-iam-docs/content/docs/server/hono.mdx')
    expect(page).toContain('**The server behind the proxy.**')
    const sample = codeBlocks(page).find((code) => code.includes('The server behind may ignore case')) ?? ''
    // Refusing upper case and `;` alone let the Kelvin sign through, which a server that folds Unicode reads as `k`.
    expect(sample).toContain('/^[a-z0-9._-]+$/.test(part)')
    expect(sample).toContain('plain(resource.type) && plain(resource.id)')
    expect(sample).toContain('{ type: IAM_UNKNOWN_RESOURCE, attributes: {} }')
  })

  it('the Next page says a rewrite to an outside server needs the check there', () => {
    const page = read('docs/duck-iam-docs/content/docs/server/next.mdx')
    expect(page).toContain('A rewrite to an outside server')
    expect(page).toContain('Guard the route where the backend serves it.')
  })
})

// A lookup inside the scope the path names found acme's post for ACME under a case-insensitive org column, so a ban
// held in acme did not apply. The samples now compare the row's own org with the scope exactly.
describe('a row looked up inside a claimed scope must have that org exactly', () => {
  it('the nested samples compare post.orgId with the scope, in getResourceAttributes and in the handler', () => {
    for (const page of ['express', 'hono', 'next']) {
      const text = read(`docs/duck-iam-docs/content/docs/server/${page}.mdx`)
      expect(text, page).toContain('const post = found?.orgId === scope ? found : null')
      expect(text, page).toMatch(/if \(!post \|\| post\.orgId !== /)
    }
  })

  it('the advice says the lookup alone proves nothing, and the auth bridge checks in the row org', () => {
    expect(read('docs/duck-iam-docs/content/docs/server/index.mdx')).toContain(
      'The lookup alone proves nothing: a column can find the row for another spelling of the org.',
    )
    expect(read('packages/duck-iam/SECURITY.md')).toContain('The lookup alone is not enough')
    const bridge = read('docs/duck-iam-docs/content/docs/guides/auth-bridge.mdx')
    expect(bridge).toContain('resolveMembership(post.orgId, identity.id, {})')
    expect(bridge).not.toContain('    scope: orgId,\n')
  })
})

// Worked example A's ways out (targets, a narrowed shape, allow-overrides) let the same read through in another tenant
// too, since targets and shapes cannot read attributes. The page now shows the guard as an allow under 'and'.
describe("core-evaluate.md's worked example A keeps the tenant guard", () => {
  it('shows the guard as an allow on the granted pairs, and says the old ways out remove it', () => {
    const text = read('packages/duck-iam/docs/reference/core-evaluate.md')
    expect(text).not.toContain('- give it `targets` that exclude the request, or')
    expect(text).toContain('The ways to\nmake it so each remove the guard.')
    expect(text).toMatch(
      /effect: 'allow',\n {6}priority: 10,\n {6}actions: \['read'\],\n {6}resources: \['post'\],\n {6}conditions: \{\n {8}all: \[\{ field: 'subject\.attributes\.tenant', operator: 'eq', value: '\$resource\.attributes\.tenant' \}\]/,
    )
    expect(text).toContain('so `*`/`*` here would allow every request inside a tenant')
  })
})

// A replica wired from core-engine.md's setInvalidator sample read IAM_INVALIDATOR_SECRET, which the fleet never
// sets, so it signed nothing and its peers dropped its revokes until cacheTTL.
describe('every doc reads the invalidator secret from one variable', () => {
  it('names IAM_INVALIDATE_SECRET, never IAM_INVALIDATOR_SECRET', async () => {
    const stale: string[] = []
    for (const dir of ['packages/duck-iam/docs', 'docs/duck-iam-docs/content/docs', 'skills']) {
      for await (const f of glob('**/*.{md,mdx}', { cwd: join(REPO, dir) })) {
        if (read(dir, f).includes('IAM_INVALIDATOR_SECRET')) stale.push(`${dir}/${f}`)
      }
    }
    expect(stale).toEqual([])
    expect(read('packages/duck-iam/docs/reference/core-engine.md')).toContain(
      'createIamRedisInvalidator({ client: redis, secret: process.env.IAM_INVALIDATE_SECRET })',
    )
  })
})

// The compliance sample's supports literal lacked a key OptionalSupport requires, so it no longer type-checked.
describe("adapters-runtime.md's compliance sample names every optional method", () => {
  it('lists exactly the keys of OPTIONAL_METHODS in its supports literal', () => {
    const text = read('packages/duck-iam/docs/reference/adapters-runtime.md')
    const start = text.indexOf("runAdapterCompliance('MyAdapter'")
    expect(start).toBeGreaterThan(-1)
    const literal = text.slice(text.indexOf('supports: {', start), text.indexOf('\n  },', start))
    const keys = [...literal.matchAll(/^ {4}(\w+): (?:true|false),$/gm)].map((m) => m[1])
    expect([...keys].sort()).toEqual([...OPTIONAL_METHODS].sort())
  })
})

// The production guide's recommended hooks wrote the whole request to the audit log and Sentry, and the request holds
// the subject's stored attributes and the environment's IP address.
describe("the production guide's hook set sends ids only", () => {
  it('copies ids out of the request in onDeny and onError, and says what the request holds', () => {
    const text = read('docs/duck-iam-docs/content/docs/guides/production.mdx')
    const i = text.indexOf('## Recommended hook set')
    const block = text.slice(text.indexOf('```ts', i), text.indexOf('```\n', text.indexOf('```ts', i) + 5))
    expect(block).not.toMatch(/extra: \{ req \}|kind: 'deny', req,/)
    expect(block).toContain('subjectId: req.subject.id,')
    expect(block).toContain('tags: { action: req.action, resource: req.resource?.type },')
    // A check with no resource reaches the hooks, an acting session is logged with its operator, and a deny the
    // engine made without evaluating, which a permissions() batch reports to onDeny, says so.
    expect(block).toContain('resource: { type: req.resource?.type, id: req.resource?.id },')
    expect(block).toContain('operatorId: req.subject.attributes.operatorId ?? null,')
    expect(block).toContain('failure: decision.failure,')
    expect(text).toContain(
      'It holds the subject with its stored attributes, the resource with its attributes, and the\nenvironment',
    )
  })
})

// Behind a gate that takes the type from the path, the Prometheus sample added a label set per requested path.
describe("the metrics page's Prometheus sample labels only declared values", () => {
  it('maps actions and resources outside the declared lists to other, and says why', () => {
    const text = read('docs/duck-iam-docs/content/docs/advanced/metrics.mdx')
    expect(text).not.toContain('action: event.action, resource: event.resource')
    expect(text).toContain('resource: label(knownResources, event.resource),')
    expect(text).toContain("(known.has(value) ? value : 'other')")
    expect(text).not.toContain("come from the caller's declared unions")
    expect(text).toContain('a gate that takes the type from the path passes request text there')
  })
})

// SECURITY: chapter 6's middleware compared `parts[0] === 'documents'` and checked every other segment as the team.
// Express serves /DOCUMENTS from the documents routes, so Bob read Alice's draft in another team as `read team`. It also
// read the id from the raw path, while Express hands the route `:id` decoded, so `doc%2D3` missed a deny on `doc-3`.
describe("the course's Express middleware reads the path as Express routes it", () => {
  it('checks the documents segment in any case, the id decoded, and a segment no route serves as unknown', () => {
    const page = read('docs/duck-iam-docs/content/docs/course/chapter-6.mdx')
    const sample = codeBlocks(page).find((code) => code.includes("app.use('/teams/:team', iamAccessMiddleware")) ?? ''
    const source = /getResource: (\(req\) => \{[\s\S]*?\n\s*\}),\n\s*getScope/.exec(sample)?.[1]
    expect(source, 'no getResource in the middleware sample').toBeDefined()
    const getResource = new Function(
      'IAM_UNKNOWN_RESOURCE',
      'iamNormalizePathname',
      'iamPathIsAmbiguous',
      `return ${source}`,
    )(IAM_UNKNOWN_RESOURCE, iamNormalizePathname, iamPathIsAmbiguous) as (req: { path: string }) => {
      type: string
      id?: string
    }
    for (const path of ['/documents/doc-3', '/DOCUMENTS/doc-3', '/Documents/doc-3', '/documents/doc%2D3']) {
      expect(getResource({ path }), path).toMatchObject({ type: 'document', id: 'doc-3' })
    }
    expect(getResource({ path: '/members' }).type).toBe(IAM_UNKNOWN_RESOURCE)
    expect(getResource({ path: '/documents/doc%2F3' }).type).toBe(IAM_UNKNOWN_RESOURCE)
    expect(getResource({ path: '/' }).type).toBe('team')
  })
})

// SECURITY: chapter 6's create handler stored `req.body.status`, and its PATCH samples the body's status, after a check
// of create or update. Bob, an editor, archived his own document, which chapter 2 grants to admins alone, and no one
// could change or delete it after. A status that was not text made every check of the document deny, and a body that
// was not JSON gave 500.
describe('the course samples check the status a body sets', () => {
  const blocks = codeBlocks(read('docs/duck-iam-docs/content/docs/course/chapter-6.mdx'))
  // The blocks that call the writes; src/documents.ts, which defines them, stores what it is handed.
  const writers = blocks.filter((code) =>
    /(?<!function )\b(createDocument|setDocumentStatus|updateDocument)\(/.test(code),
  )

  it('reads the status through bodyStatus, and answers 400 before storing one it does not know', () => {
    for (const code of writers) {
      expect(code).not.toMatch(/req\.body\.status|const \{ status \} = await/)
      expect(code).toMatch(/const status = bodyStatus\(/)
      expect(code).toMatch(/if \(!status\b[^)]*\) /)
    }
    const helper = blocks.find((code) => code.includes('export function bodyStatus(')) ?? ''
    expect(helper).toContain("typeof body === 'object' && body !== null")
    expect(helper).toContain('allowed.find((known) => known === status) ?? null')
    expect(writers.length).toBe(3)
  })

  it('checks archive wherever a body may set archived, and creates no archived document', () => {
    for (const code of writers) {
      const lists = [...code.matchAll(/bodyStatus\([^\n]*?, \[([^\]]*)\]\)/g)].map((m) => m[1])
      expect(lists.length).toBeGreaterThan(0)
      if (lists.some((list) => list?.includes("'archived'"))) expect(code).toMatch(/'archive', 'document'/)
    }
    const create = writers.find((code) => code.includes("app.post('/teams/:team/documents'")) ?? ''
    expect(create).toContain("bodyStatus(req.body, ['draft', 'published'])")
    expect(create.indexOf("can.with('create'")).toBeGreaterThan(-1)
    expect(create.indexOf('bodyStatus(req.body')).toBeLessThan(create.indexOf("can.with('create'"))
  })

  // A scope written in the positional id's place was taken as the id, and the check ran unscoped. With `!`, a check
  // whose await was dropped compiled and let everyone through.
  it('names the scope through can.with, and denies on anything but true', () => {
    const checked = writers.filter((code) => code.includes('createIamSubjectCan('))
    expect(checked.length).toBe(2)
    for (const code of checked) {
      expect(code).not.toMatch(/\bcan\('/)
      expect(code).not.toMatch(/!\(await can/)
      expect(code).toMatch(/\(await can\.with\([^)]*\)\) !== true/)
    }
  })

  it('answers 400 to a body that is not JSON on Hono and Next', () => {
    const readers = writers.filter((c) => /\breq\.json\(\)/.test(c))
    expect(readers.length).toBe(2)
    for (const code of readers) expect(code).toContain('req.json().catch(() => null)')
  })
})

// Chapter 3's suspension exercise put the rule in `document-ownership`, whose target is update, delete and share. So
// the rule never saw a create or an archive, whatever it named, and a suspended user still created documents.
describe("the course's suspension exercise reaches every write", () => {
  it('puts the rule in document-lifecycle, on every write, and checks create too', () => {
    const page = read('docs/duck-iam-docs/content/docs/course/chapter-3.mdx')
    const exercise = fenced(sectionOf(page, '## Try it'), false).find((line) => line.startsWith('2. ')) ?? ''
    expect(exercise).not.toContain('Add a suspension rule to `document-ownership`')
    expect(exercise).toContain("r.deny().on('create', 'update', 'delete', 'share', 'archive').of('document')")
    expect(exercise).toMatch(/to `document-lifecycle`/)
    expect(exercise).toMatch(/nor create one/)
  })
})

/** The sample that holds `marker`, run as printed: the policies it declares under `names`. */
function sample(page: string, marker: string, names: string[], scope: Record<string, unknown>): unknown[] {
  const code = codeBlocks(read('docs/duck-iam-docs/content/docs', page)).find((c) => c.includes(marker))
  expect(code, `${page}: no sample holds ${marker}`).toBeDefined()
  const body = (code ?? '').replace(/^import .*$/gm, '')
  return new Function(...Object.keys(scope), `${body}\nreturn [${names.join(', ')}]`)(...Object.values(scope))
}

// SECURITY: the cross-policy page's layering samples ended in `r.allow().on('*').of('*')`. The roles vote only on a pair
// some role grants, so on any other pair that allow was the only vote, and a subject with no role read the billing. The
// hours samples, there and on the targets and layered pages, denied the night and allowed the rest, so a check with no
// `hour`, which is every check the server integrations make, was allowed at any time.
describe('the layering samples grant nothing the roles do not, and refuse a check with no hour', () => {
  // The quick start's access config and roles (guides/index.mdx, steps 2 and 3), which the cross-policy page names, with
  // the admin granting only the pairs it names. The quick start's admin now has grantAll('*'), which leaves no pair
  // ungranted, so this copy keeps the older admin to test what a catch-all allow does on a pair no role grants.
  const access = createIam({
    actions: ['create', 'read', 'update', 'delete', 'manage'],
    resources: ['post', 'comment', 'user', 'team', 'billing'],
    roles: ['viewer', 'editor', 'moderator', 'admin'],
  })
  const viewer = access.defineRole('viewer').grantRead('post', 'comment').build()
  const editor = access
    .defineRole('editor')
    .inherits('viewer')
    .grant('create', 'post')
    .grant('update', 'post')
    .grant('create', 'comment')
    .grant('update', 'comment')
    .build()
  const moderator = access.defineRole('moderator').inherits('editor').grant('delete', 'post').grant('delete', 'comment')
  const admin = access
    .defineRole('admin')
    .inherits('moderator')
    .grantCRUD('user')
    .grant('manage', 'team')
    .grant('manage', 'billing')
    .build()
  const roles = [viewer, editor, moderator.build(), admin]

  const engineOf = (policies: unknown[]) =>
    access.createEngine({
      adapter: new IamMemoryAdapter({
        roles,
        policies: policies as never,
        assignments: { 'user-bob': ['editor'] },
      }),
    })
  const post = { type: 'post' as const, attributes: {} }

  it('cross-policy.mdx: the two layers allow no pair the roles leave out, and no write without an hour', async () => {
    const engine = engineOf(
      sample('core/cross-policy.mdx', "definePolicy('business-hours')", ['businessHours', 'contentSafety'], {
        definePolicy,
      }),
    )
    expect(await engine.can('user-bob', 'update', post, { hour: 12 })).toBe(true)
    expect(await engine.can('user-bob', 'update', post, { hour: 3 })).toBe(false)
    expect(await engine.can('user-bob', 'update', post)).toBe(false)
    expect(await engine.can('nobody', 'read', { type: 'billing', attributes: {} })).toBe(false)
    expect(await engine.can('nobody', 'delete', { type: 'team', attributes: {} }, { hour: 12 })).toBe(false)
    const section = sectionOf(
      read('docs/duck-iam-docs/content/docs/core/cross-policy.mdx'),
      '## Strict AND in practice',
    )
    expect(section).toContain('title="A catch-all allow is a real grant"')
    expect(section).not.toContain('That is what makes layering safe')
    expect(section).toMatch(/getEnvironment: \(req\) => \(\{ \.\.\.iamExtractEnvironment\(req\), hour: /)
  })

  it('targets.mdx: write-restrictions refuses a write without an hour', async () => {
    const engine = engineOf(
      sample('core/policies/targets.mdx', "definePolicy('write-restrictions')", ['writePolicy'], { definePolicy }),
    )
    expect(await engine.can('user-bob', 'update', post, { hour: 12 })).toBe(true)
    expect(await engine.can('user-bob', 'update', post, { hour: 22 })).toBe(false)
    expect(await engine.can('user-bob', 'update', post)).toBe(false)
  })

  it('example-layered.mdx: business-hours refuses a write without an hour', async () => {
    const layered = createIam({
      actions: ['create', 'read', 'update', 'delete', 'publish'],
      resources: ['post', 'comment'],
      roles: ['editor'],
    })
    const [hours] = sample('core/policies/example-layered.mdx', "definePolicy('business-hours')", ['businessHours'], {
      access: layered,
    })
    const engine = layered.createEngine({
      adapter: new IamMemoryAdapter({
        roles: [layered.defineRole('editor').grantCRUD('post').build()],
        policies: [hours as never],
        assignments: { 'u-ed': ['editor'] },
      }),
    })
    expect(await engine.can('u-ed', 'update', post, { hour: 14 })).toBe(true)
    expect(await engine.can('u-ed', 'update', post, { hour: 22 })).toBe(false)
    expect(await engine.can('u-ed', 'update', post)).toBe(false)
  })
})

// Three samples put a rule on '*' of '*' (or on every resource) in a policy with no target. The policy then covered
// every request, and one no allow rule matched voted the default deny: an editor could create no post. The
// classified-docs break-glass allow also granted an incident commander every pair no role grants.
describe('the ranked and deny samples abstain on requests they are not about', () => {
  const editor = defineRole('editor').grant('create', 'post').grant('update', 'post').grant('read', 'post').build()
  const commander = defineRole('incident-commander').grant('read', 'document').build()
  const [tiered, contentPolicy, myPolicy] = [
    ...sample('core/policies/combining-algorithms.mdx', "definePolicy('classified-docs')", ['tiered'], {
      definePolicy,
    }),
    ...sample('core/policies/building.mdx', "definePolicy('content-policy')", ['contentPolicy'], { definePolicy }),
    ...sample('core/policies/building.mdx', "defineRule('maintenance-deny')", ['myPolicy'], {
      definePolicy,
      defineRule,
    }),
  ]
  for (const [name, policy] of [
    ['classified-docs', tiered],
    ['content-policy', contentPolicy],
    ['my-policy', myPolicy],
  ]) {
    it(`${name}: an editor still creates a post`, async () => {
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({
          roles: [editor, commander],
          policies: [policy as never],
          assignments: { e: ['editor'], ic: ['incident-commander'] },
        }),
      })
      expect(await engine.can('e', 'create', { type: 'post', attributes: {} }, { maintenanceMode: false })).toBe(true)
      expect(await engine.can('ic', 'delete', { type: 'post', attributes: {} }, { breakGlass: true })).toBe(false)
    })
  }
})

// The nesting page labelled `scoped-update` as in hours, but its rule checked only `hour gte 9`, so it allowed at 23:00.
describe("the nesting page's in-hours rule closes at the end of the hours", () => {
  it('scoped-update allows from 9:00 to 17:00 only', async () => {
    const code = codeBlocks(read('docs/duck-iam-docs/content/docs/core/policies/nesting.mdx')).find((c) =>
      c.includes("defineRule('scoped-update')"),
    )
    const src = (code ?? '').slice((code ?? '').indexOf("defineRule('scoped-update')"))
    const rule = new Function('defineRule', `return ${src.slice(0, src.indexOf('.build()') + '.build()'.length)}`)(
      defineRule,
    )
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({
        roles: [defineRole('editor').grant('update', 'post').build()],
        policies: [definePolicy('hours').addRule(rule).build()],
        assignments: { e: ['editor'] },
      }),
    })
    const own = { type: 'post', attributes: { ownerId: 'e' } }
    const at = (hour: number) => engine.can('e', 'update', own, { hour })
    expect([await at(8), await at(9), await at(16), await at(17), await at(23)]).toEqual([
      false,
      true,
      true,
      false,
      false,
    ])
  })
})

// The scoped roles page said to derive the scope from "a verified path parameter". The path is the client's to write,
// so a member of one org named it and deleted a post of another. The server pages call such a scope only a claim.
describe('the scoped roles page calls a scope the request names only a claim', () => {
  it('drops the verified path parameter and says the record must belong to the scope', () => {
    const page = read('docs/duck-iam-docs/content/docs/core/roles/scoped.mdx')
    const gotcha = fenced(page, false).find((line) => line.startsWith('- **Scope is not authentication.**')) ?? ''
    expect(gotcha).not.toContain('verified path parameter')
    expect(gotcha).toContain('the path, the query or the body, is only a claim')
    expect(gotcha).toContain('the record must belong to it')
    expect(gotcha).toContain('(/duck-iam/server#where-the-scope-comes-from)')
  })
})

// core-schema.md said the validator does not reserve '__rbac__', that savePolicy stores a policy under it and that both
// are evaluated. Since 6.0.0 the validator answers RESERVED_ID, savePolicy refuses it, and a stored row denies every
// check. A reader who trusted the page would keep a row that locks everyone out.
describe('core-schema.md says what the engine does with a policy under the id __rbac__', () => {
  it('calls the id refused by the validator, the save and the loader', () => {
    const page = read('packages/duck-iam/docs/reference/core-schema.md')
    const reserved = sectionOf(page, "### 6.2 `'__rbac__'`")
    expect(validatePolicy({ id: '__rbac__', name: 'x', rules: [] }).issues.map((i) => i.code)).toContain('RESERVED_ID')
    expect(page).not.toMatch(/validator does\s+not reserve it/)
    expect(page).not.toMatch(/\| The reserved policy id `'__rbac__'` \| `validatePolicy` \| Accepted/)
    expect(page).not.toContain('Neither is enforced by the validator')
    expect(page).not.toMatch(/`'__rbac__'`\. Both validate clean/)
    expect(reserved).toContain('answers\n`RESERVED_ID`')
    expect(reserved).toContain('`IAM_POLICY_COMPILE_FAILED`')
    expect(reserved).toContain('every check is denied')
  })
})

// The 6.0.0 changelog said production skips an undefined in subject.roles and counts the rest, and development refuses
// with IAM_ENGINE_INTERPRETER_DISAGREEMENT. 6.0.0 denies it in both modes with IAM_VALIDATION_FAILED, as the same
// section says for the other request fields.
describe('the 6.0.0 changelog says an undefined in subject.roles is denied', () => {
  it('in both files, and the engine agrees', async () => {
    for (const file of ['docs/duck-iam-docs/content/docs/changelog.mdx', 'packages/duck-iam/CHANGELOG.md']) {
      const text = read(file)
      expect(text, file).not.toContain('Production skips it, or an object in its place')
      expect(text, file).toContain('denies the check in both modes, and `onError` gets `IAM_VALIDATION_FAILED`')
    }
    const reader = defineRole('reader').grant('read', 'doc').build()
    for (const mode of ['production', 'development'] as const) {
      const codes: string[] = []
      const engine = new IamEngine({
        mode,
        adapter: new IamMemoryAdapter({ roles: [reader] }),
        hooks: {
          onError: (err) => {
            codes.push((err as { code?: string }).code ?? '')
          },
        },
      })
      const subject = { id: 'u', roles: [undefined, 'reader'] as never, attributes: {} }
      const decision = await engine.authorize({ subject, action: 'read', resource: { type: 'doc', attributes: {} } })
      expect(typeof decision === 'boolean' ? decision : decision.allowed, mode).toBe(false)
      expect(codes, mode).toEqual(['IAM_VALIDATION_FAILED'])
    }
  })
})

// SECURITY: the dollar-variables page denied a read when `clearance lt level`, and said a non-numeric clearance is a
// field-side miss, so the deny does not fire. A missing clearance did miss, and with the trailing allow a subject with
// no clearance read every classified document. A text clearance throws instead, so the policy denies.
describe('the clearance sample denies every read the clearance does not reach', () => {
  it('denies a missing, null or text clearance, and allows one that reaches the level', async () => {
    const page = read('docs/duck-iam-docs/content/docs/core/policies/dollar-variables.mdx')
    expect(page).not.toContain('A missing or non-numeric `subject.attributes.clearance` is a field-side match failure')
    const code = codeBlocks(page).find((c) => c.includes(".rule('insufficient-clearance'")) ?? ''
    const policy = new Function(
      'definePolicy',
      `return definePolicy('clearance').name('Clearance')\n${code}\n.build()`,
    )(definePolicy)
    const reader = defineRole('reader').grant('read', 'document').build()
    const canRead = async (attributes: IamPrimitives.Attributes) => {
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({
          roles: [reader],
          policies: [policy],
          assignments: { u: ['reader'] },
          attributes: { u: attributes },
        }),
        hooks: { onPolicyError: () => {} },
      })
      return engine.can('u', 'read', { type: 'document', attributes: { classificationLevel: 3 } })
    }
    expect(await canRead({ clearance: 5 })).toBe(true)
    expect(await canRead({ clearance: 1 })).toBe(false)
    expect(await canRead({})).toBe(false)
    expect(await canRead({ clearance: null })).toBe(false)
    expect(await canRead({ clearance: '5' })).toBe(false)
  })
})

// The explain page said validatePolicy warns with UNRESOLVABLE_FIELD when the root is wrong "or the attribute name
// differs". It checks only the root and blocked or empty segments, by design, so a reader trusted it to catch a typo
// that it never reports.
describe('the explain page says validatePolicy checks the root of a path, not its names', () => {
  const issuesOf = (field: string) =>
    validatePolicy({
      id: 'p',
      name: 'p',
      algorithm: 'deny-overrides',
      rules: [
        {
          id: 'r',
          effect: 'deny',
          priority: 10,
          actions: ['read'],
          resources: ['post'],
          conditions: { all: [{ field, operator: 'eq', value: true }] },
        },
      ],
    }).issues.map((issue) => issue.code)

  it('matches what the validator reports', () => {
    expect(issuesOf('user.attributes.suspended')).toContain('UNRESOLVABLE_FIELD')
    expect(issuesOf('subject.attribute.suspended')).toEqual([])
    expect(issuesOf('subject.attributes.suspnded')).toEqual([])
    const section = sectionOf(
      read('docs/duck-iam-docs/content/docs/advanced/explain.mdx'),
      '### My condition points at the wrong field',
    )
    expect(section).not.toMatch(/`validatePolicy` warns about this at authoring time/)
    expect(section).toMatch(/It does not check a\s+name below the root/)
  })
})

// SECURITY: the typed-config pages said an action or resource typo is a silent deny. That holds in an allow. In a deny,
// or in its policy's target, the deny never matches and the request is allowed, so the promise took away the reason to
// test each deny.
describe('the typed-config pages say a typo in a deny allows', () => {
  it('in the comparison table and prose, and in the overview callout', async () => {
    const comparison = read('docs/duck-iam-docs/content/docs/advanced/config/comparison.mdx')
    const overview = read('docs/duck-iam-docs/content/docs/advanced/config/index.mdx')
    expect(comparison).not.toMatch(/\| Action typo \(`'raed'` for `'read'`\) \| Silent runtime deny \|/)
    expect(comparison).not.toMatch(/\| Unknown resource type \| Silent runtime deny \|/)
    expect(comparison).toContain('In a deny, the deny never fires and the request is **allowed**')
    expect(comparison).toContain('`access.validatePolicy` answers `UNREACHABLE_TARGET`')
    expect(overview).not.toContain('title="A typo in an untyped permission is a silent deny"')
    expect(overview).toContain('fails open: the deny never matches and the request is allowed')

    // What the pages now say: the deny with a typo stops nothing, and the typed validator reports it.
    const editor = defineRole('editor').grant('delete', 'post').build()
    const policy = definePolicy('owner-only')
      .name('Owner Only')
      .rule('owner-changes', (r) =>
        r
          .allow()
          .on('delete')
          .of('post')
          .when((w) => w.isOwner()),
      )
      .rule('keep-published', (r) =>
        r
          .deny()
          .on('delte')
          .of('post')
          .when((w) => w.resourceAttr('status', 'eq', 'published')),
      )
      .build()
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ roles: [editor], policies: [policy], assignments: { u: ['editor'] } }),
    })
    const published = { type: 'post', attributes: { ownerId: 'u', status: 'published' } }
    expect(await engine.can('u', 'delete', published)).toBe(true)
    const access = createIam({ actions: ['delete'], resources: ['post'] })
    expect(access.validatePolicy(policy).issues.map((i) => i.code)).toEqual(['UNREACHABLE_TARGET'])
  })
})

// SECURITY: the "Mixing the two" sample validated the admin UI's policy and then saved only the app's own, so the
// admin's restriction never reached the engine. Saved as it was, a root the admin misspelled passed `valid`, since
// UNRESOLVABLE_FIELD is a warning, and its deny never fired.
describe('the mixing sample saves the policy it validated and refuses a field that resolves to nothing', () => {
  it('saves raw, filters the two warnings, and the warning is what the page says', () => {
    const page = read('docs/duck-iam-docs/content/docs/advanced/config/comparison.mdx')
    const code = codeBlocks(page).find((c) => c.includes('await loadPolicyFromAdminUi()')) ?? ''
    expect(code).toMatch(/await engine\.admin\.savePolicy\(raw as AccessControl\.IPolicy<[^>]*>\)/)
    expect(code).toContain("i.type === 'error' || i.code === 'UNRESOLVABLE_FIELD' || i.code === 'UNRESOLVABLE_VALUE'")
    expect(code).not.toContain('if (!check.valid)')
    const typo = validatePolicy({
      id: 'suspension',
      name: 'Suspension',
      algorithm: 'deny-overrides',
      rules: [
        {
          id: 'suspended-nothing',
          effect: 'deny',
          priority: 100,
          actions: ['read'],
          resources: ['post'],
          conditions: { all: [{ field: 'subjct.attributes.suspended', operator: 'eq', value: true }] },
        },
      ],
    })
    expect(typo.valid).toBe(true)
    expect(typo.issues.map((i) => `${i.type} ${i.code}`)).toEqual(['warning UNRESOLVABLE_FIELD'])
  })
})

// The reference index said core-schema.md documents 24 validation codes. The union has 25.
describe('the reference index counts the validation codes the code has', () => {
  it('matches the ValidationCode union', () => {
    const types = readFileSync(join(PKG, 'src/core/validate/validate.types.ts'), 'utf8')
    const union = /export type ValidationCode =([\s\S]*?)\n\n/.exec(types)?.[1] ?? ''
    const codes = [...union.matchAll(/\|\s*'([A-Z_]+)'/g)].length
    expect(codes).toBeGreaterThan(20)
    const index = read('packages/duck-iam/docs/reference/README.md')
    expect(index).toContain(`the ${codes} validation codes`)
  })
})

// The docs said to convert a Postgres numeric or bigint with Number() before a numeric check. Number(null) is 0, so a
// NULL amount passed `amount lte 10000`, and an int8 past 2^53 rounds onto its neighbour, so two accounts' ids compared
// equal and one read the other's invoice.
describe('the number advice keeps NULL missing and refuses an int8 a number cannot hold', () => {
  it('on the conditions page, in the course and in both changelogs', () => {
    const conditions = read('docs/duck-iam-docs/content/docs/core/policies/conditions.mdx')
    expect(conditions).not.toContain('with `Number()` before the check.')
    const helper = codeBlocks(conditions).find((c) => c.includes('function dbNumber(')) ?? ''
    expect(helper).toContain('if (value === null) return null')
    expect(helper).toContain('!Number.isSafeInteger(n)')
    const course = read('docs/duck-iam-docs/content/docs/course/chapter-3.mdx')
    expect(course).not.toContain('convert it with `Number()` first')
    expect(course).toContain('Keep a `NULL` as `null`, since `Number(null)` is `0`')
    for (const file of ['docs/duck-iam-docs/content/docs/changelog.mdx', 'packages/duck-iam/CHANGELOG.md']) {
      const text = read(file)
      expect(text, file).not.toMatch(/numbers with\n\s*`Number\(\)`, ids as text/)
      expect(text, file).toMatch(/keeping a `NULL` as `null` and refusing one past `Number\.MAX_SAFE_INTEGER`/)
    }
  })
})

// The course index listed createIam typing for chapter 8, which never uses createIam.
describe('the course index lists only what each chapter teaches', () => {
  it('names createIam for chapter 8 only if chapter 8 uses it', () => {
    const index = read('docs/duck-iam-docs/content/docs/course/index.mdx')
    const row = index.split('\n').find((line) => line.startsWith('| [8](/duck-iam/course/chapter-8)')) ?? ''
    expect(row).not.toBe('')
    const chapter = read('docs/duck-iam-docs/content/docs/course/chapter-8.mdx')
    if (row.includes('createIam')) expect(chapter).toMatch(/\bcreateIam\(/)
    for (const step of ['adapter', 'production mode', 'invalidation', 'monitoring', 'validation']) {
      expect(row.toLowerCase()).toContain(step)
    }
  })
})

// SECURITY: the adapter migration recipe replayed grants from getSubjectRoles and getSubjectScopedRoles, which return
// only the grants active now and no window. From Drizzle to Drizzle, a grant on probation lost the attribute a deny
// read, a grant that should end became permanent, and one that had not started was lost.
describe('the adapter migration recipe keeps each grant window and attributes', () => {
  it('reads Drizzle grants from iam_assignments and replays them with their terms', () => {
    const page = read('docs/duck-iam-docs/content/docs/adapters/comparison.mdx')
    const recipe = sectionOf(page, '## Migrating between adapters')
    expect(recipe).not.toContain('When you leave Drizzle')
    expect(recipe).not.toContain('only the constructor line and the data move')
    expect(recipe).toContain('On Drizzle, read them from `iam_assignments` instead')
    expect(recipe).toContain('`IAM_ASSIGN_GRANT_HELD`')
    expect(recipe).toContain('`IAM_ASSIGN_OPTIONS_UNSUPPORTED`')
    const loop = codeBlocks(recipe).find((c) => c.includes('.from(iamAssignments)')) ?? ''
    expect(loop).toMatch(
      /assignRole\(row\.subjectId, row\.roleId, row\.scope \?\? undefined, \{\s*startsAt,\s*expiresAt,/,
    )
    expect(loop).toContain('attributes: attributes ?? undefined')
    // Postgres reads '-infinity' as -Infinity: as an expiresAt the grant has ended, as a startsAt one never starts.
    expect(loop).toContain('if (ends <= now || starts === Number.POSITIVE_INFINITY) continue')
    expect(loop).toContain('const startsAt = Number.isFinite(starts) ? new Date(starts) : undefined')
    expect(loop).toContain('throw new Error(`Not a grant bound: ')
  })
})

// The skill's weekend policy was a deny on [0, 6] alone. A policy that covers a write and allows nothing denies it, so
// it denied every create, update and delete for everyone, every day.
describe("the skill's weekend policy denies only the weekend", () => {
  it('allows a weekday write, and denies a weekend one and one with no dayOfWeek', async () => {
    const skill = read('skills/duck-iam/SKILL.md')
    const code = codeBlocks(skill).find((c) => c.includes("access.definePolicy('owner-access')")) ?? ''
    const access = createIam({
      actions: ['create', 'read', 'update', 'delete', 'publish'],
      resources: ['post', 'comment', 'user'],
      roles: ['editor'],
    })
    const [writes] = new Function('access', `${code}\nreturn [weekdayWrites]`)(access) as [AccessPolicy]
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({
        roles: [defineRole('editor').grant('create', 'post').build()],
        policies: [writes],
        assignments: { 'user-1': ['editor'] },
      }),
    })
    const create = (environment: { dayOfWeek?: number }) =>
      engine.can('user-1', 'create', { type: 'post', attributes: {} }, environment)
    expect(await create({ dayOfWeek: 1 })).toBe(true)
    expect(await create({ dayOfWeek: 5 })).toBe(true)
    expect(await create({ dayOfWeek: 6 })).toBe(false)
    expect(await create({ dayOfWeek: 0 })).toBe(false)
    expect(await create({})).toBe(false)
    expect(skill).toContain('policies: [weekdayWrites, ownerPolicy]')
    expect(skill).toMatch(/interface AppContext extends DotPath\.IDefaultContext/)
  })
})

// The gates took the package's own request type, which Express's Request did not meet, so the pages cast each mount.
// They mount as they are now, and the handler after a guard keeps the parameters Express reads from its route: see
// src/server/express/__tests__/express-mount-types.test.ts.
describe('the Express pages mount the gates with no cast', () => {
  it('passes the nested route its guard as it is, and no page tells the reader to cast', () => {
    const page = read('docs/duck-iam-docs/content/docs/server/express.mdx')
    const code = codeBlocks(page).find((c) => c.includes("'/orgs/:orgId/posts/:postId'")) ?? ''
    expect(code).toContain('getScope: (req) => req.params?.orgId,')
    expect(code).toContain('const post = await posts.find({ orgId: req.params.orgId, id: req.params.postId })')
    const pages = [
      'docs/duck-iam-docs/content/docs/server/express.mdx',
      'docs/duck-iam-docs/content/docs/course/chapter-6.mdx',
      'docs/duck-iam-docs/content/docs/core/cross-policy.mdx',
      'docs/duck-iam-docs/content/docs/guides/index.mdx',
      'docs/duck-iam-docs/content/docs/guides/production.mdx',
      'docs/duck-iam-docs/content/docs/advanced/engine/admin.mdx',
      'docs/duck-iam-docs/content/docs/client/vue.mdx',
      'packages/duck-iam/README.md',
      'packages/duck-iam/docs/reference/server.md',
      'skills/duck-iam/SKILL.md',
    ]
    const cast = /as unknown as (RequestHandler|Router|ExpressRouterLike)\b|\bas Component\b|need(s)? a cast|cast where/
    expect(pages.filter((f) => cast.test(read(f)))).toEqual([])
  })
})
