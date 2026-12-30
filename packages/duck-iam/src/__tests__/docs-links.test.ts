/**
 * Every link a reader follows from the docs reaches a page, and every `#anchor` a heading on it.
 *
 * It reads the site pages under docs/duck-iam-docs/content/docs (api/ is not synced to the site, so a link into it
 * is broken), the package README and FAQ, packages/duck-iam/docs, the skill, the root README, the examples' READMEs,
 * and the comments in packages/duck-iam/src. It resolves:
 * - `/duck-iam/<route>`, in link syntax, `href` or bare text such as a Mermaid label, and the same route on
 *   https://gentleduck.org: `<route>.mdx` or `<route>/index.mdx` under the site's content;
 * - a relative link: on a site page against the page's own route, as a browser does; elsewhere against the file.
 * Anchors are slugged as github-slugger does, with `-1` on a repeated heading, and an `id="..."` counts too.
 * `/duck-auth/` links go to the sibling package's site and are not checked here.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import { describe, expect, it } from 'vitest'

const REPO = join(import.meta.dirname, '../../../..')
const DOCS = 'docs/duck-iam-docs/content/docs'

interface IDocFile {
  /** From the repo root, with `/`. */
  path: string
  text: string
  /** A page of the site, whose relative links are routes. */
  site: boolean
}

/** The files under `dir` that `keep` takes, without node_modules or a dot folder. */
function walk(dir: string, keep: (path: string) => boolean): string[] {
  if (!existsSync(join(REPO, dir))) return []
  const out: string[] = []
  for (const entry of readdirSync(join(REPO, dir), { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue
    const path = posix.join(dir, entry.name)
    if (entry.isDirectory()) out.push(...walk(path, keep))
    else if (keep(path)) out.push(path)
  }
  return out.sort()
}

function docFiles(): IDocFile[] {
  const read = (path: string, site: boolean): IDocFile => ({ path, site, text: readFileSync(join(REPO, path), 'utf8') })
  const site = walk(DOCS, (p) => p.endsWith('.mdx') && !p.startsWith(`${DOCS}/api/`))
  const markdown = [
    'README.md',
    'packages/duck-iam/README.md',
    'packages/duck-iam/FAQ.md',
    'skills/duck-iam/SKILL.md',
    ...walk('packages/duck-iam/docs', (p) => p.endsWith('.md')),
    ...walk('examples', (p) => p.endsWith('/README.md')),
  ].filter((p) => existsSync(join(REPO, p)))
  const source = walk('packages/duck-iam/src', (p) => /\.tsx?$/.test(p) && !p.includes('/__tests__/'))
  return [
    ...site.map((p) => read(p, true)),
    ...markdown.map((p) => read(p, false)),
    ...source.map((p) => read(p, false)),
  ]
}

const FENCE = /^\s*(`{3,}|~{3,})/

/** The lines outside code fences, numbered from 1. */
function outsideFences(text: string): [number, string][] {
  const out: [number, string][] = []
  let fence: string | undefined
  text.split('\n').forEach((line, i) => {
    const mark = FENCE.exec(line)?.[1]
    if (mark) {
      if (fence === undefined) fence = (mark[0] as string).repeat(mark.length)
      else if (mark.startsWith(fence)) fence = undefined
      return
    }
    if (fence === undefined) out.push([i + 1, line])
  })
  return out
}

/** A heading's anchor as github-slugger makes it: lower case, punctuation dropped, a space a hyphen. */
function slug(heading: string): string {
  const text = heading
    .replace(/<[^>]+>/g, '')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .toLowerCase()
  let out = ''
  for (const ch of text) {
    if (ch === ' ') out += '-'
    else if (ch === '-' || ch === '_' || /[\p{L}\p{N}\p{M}]/u.test(ch)) out += ch
  }
  return out
}

function anchorsIn(text: string): Set<string> {
  const seen = new Map<string, number>()
  const out = new Set<string>()
  for (const [, line] of outsideFences(text)) {
    const heading = /^#{1,6}\s+(.*?)\s*#*\s*$/.exec(line)?.[1]
    if (heading !== undefined) {
      const base = slug(heading)
      const n = seen.get(base) ?? 0
      out.add(n === 0 ? base : `${base}-${n}`)
      seen.set(base, n + 1)
    }
    for (const m of line.matchAll(/\bid=["']([^"']+)["']/g)) out.add(m[1] as string)
  }
  return out
}

/** The files links may reach: those read, then the disk. */
class Docs {
  private readonly texts: Map<string, string>
  private readonly anchors = new Map<string, Set<string>>()

  constructor(files: IDocFile[]) {
    this.texts = new Map(files.map((f) => [f.path, f.text]))
  }

  has(path: string): boolean {
    return this.texts.has(path) || existsSync(join(REPO, path))
  }

  anchorsOf(path: string): Set<string> {
    let found = this.anchors.get(path)
    if (!found) {
      found = anchorsIn(this.texts.get(path) ?? readFileSync(join(REPO, path), 'utf8'))
      this.anchors.set(path, found)
    }
    return found
  }

  /** The page a route names; `landing` is the package's own page on the site, which has no file here. */
  pageFor(route: string): string | undefined {
    const r = route.replace(/^\/+|\/+$/g, '')
    if (r === '') return 'landing'
    if (r === 'api' || r.startsWith('api/')) return undefined
    return [`${DOCS}/${r}.mdx`, `${DOCS}/${r}/index.mdx`].find((c) => this.texts.has(c))
  }
}

function routeOf(page: string): string {
  const route = page.slice(DOCS.length + 1, -'.mdx'.length)
  return route === 'index' ? '' : route.replace(/\/index$/, '')
}

function routeProblem(docs: Docs, route: string, anchor: string | undefined): string | undefined {
  if (/\.(?:json|svg|png)$/.test(route)) return undefined
  const page = docs.pageFor(route)
  if (!page) return 'no such page'
  if (anchor && page !== 'landing' && !docs.anchorsOf(page).has(anchor)) return `no anchor #${anchor} on ${page}`
  return undefined
}

const ROUTE = String.raw`(?![\w-])((?:/[A-Za-z0-9_.-]+)*)/?(?:#([A-Za-z0-9_-]+))?`
const ABS = new RegExp(String.raw`(?<![\w.@/-])/duck-iam${ROUTE}`, 'g')
const LIVE = new RegExp(String.raw`https?://(?:www\.)?gentleduck\.(?:org|dev)/duck-iam${ROUTE}`, 'g')
const MDLINK = /\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)|\bhref=["']([^"']+)["']/g

function linkProblems(docs: Docs, file: IDocFile): string[] {
  const markdown = /\.mdx?$/.test(file.path)
  const lines = markdown ? outsideFences(file.text) : file.text.split('\n').map((l, i): [number, string] => [i + 1, l])
  const bad: string[] = []
  for (const [n, line] of lines) {
    const report = (link: string, why: string) => bad.push(`${file.path}:${n}: ${link}: ${why}`)
    // In source, what a reader sees: the comments.
    if (!markdown && !/^\s*(?:\*|\/\/|\/\*)/.test(line)) continue
    for (const m of [...line.matchAll(ABS), ...line.matchAll(LIVE)]) {
      const why = routeProblem(docs, m[1] ?? '', m[2])
      if (why) report(m[0], why)
    }
    if (!markdown) continue
    for (const m of line.matchAll(MDLINK)) {
      const target = (m[1] ?? m[2]) as string
      if (/^(?:https?:|mailto:|data:|#?\{)/.test(target)) continue
      if (target.startsWith('/')) {
        // A `/duck-iam` link is read above, and a `/duck-auth` one is the sibling package's.
        if (!/^\/duck-(?:iam|auth)(?:[/#]|$)/.test(target)) report(target, 'absolute link outside /duck-iam')
        continue
      }
      const hash = target.indexOf('#')
      const url = hash < 0 ? target : target.slice(0, hash)
      const anchor = hash < 0 ? undefined : target.slice(hash + 1)
      if (file.site) {
        let page: string | undefined = file.path
        if (url !== '') {
          const route = routeOf(file.path)
          const parent = file.path.endsWith('/index.mdx') ? route : posix.dirname(route)
          const resolved = posix.normalize(posix.join(parent, url))
          page = resolved.startsWith('..') ? undefined : docs.pageFor(resolved)
          if (!page) {
            report(target, 'no such page')
            continue
          }
        }
        if (anchor && page !== 'landing' && !docs.anchorsOf(page).has(anchor)) report(target, 'no such anchor')
        continue
      }
      const dest = url === '' ? file.path : posix.normalize(posix.join(posix.dirname(file.path), url))
      if (!docs.has(dest)) report(target, 'no such file')
      else if (anchor && /\.mdx?$/.test(dest) && !docs.anchorsOf(dest).has(anchor)) report(target, 'no such anchor')
    }
  }
  return bad
}

const files = docFiles()

describe('docs links', () => {
  it('every internal link reaches a page, and every anchor a heading on it', () => {
    const docs = new Docs(files)
    expect(files.flatMap((f) => linkProblems(docs, f))).toEqual([])
  })

  it('reads every file it should', () => {
    const paths = files.map((f) => f.path)
    for (const path of [
      'packages/duck-iam/README.md',
      'packages/duck-iam/FAQ.md',
      'skills/duck-iam/SKILL.md',
      'packages/duck-iam/docs/TEST-INVENTORY.md',
      `${DOCS}/course/chapter-1.mdx`,
      'packages/duck-iam/src/core/schema/schema.ts',
    ]) {
      expect(paths).toContain(path)
    }
    expect(paths.some((p) => p.startsWith(`${DOCS}/api/`) || p.includes('/__tests__/'))).toBe(false)
    expect(files.filter((f) => f.site).length).toBeGreaterThan(80)
  })

  it('catches each kind of broken link on its canary pages', () => {
    const canary: IDocFile[] = [
      {
        path: `${DOCS}/canary/index.mdx`,
        site: true,
        text: [
          '# Canary',
          '## Setup',
          '## Setup',
          '<div id="custom" />',
          '[route](/duck-iam/canary/other#second-part) [repeat](/duck-iam/canary#setup-1) [id](#custom)',
          '[relative](./other#second-part) [landing](/duck-iam) [asset](/duck-iam/llms.json)',
          '[no page](/duck-iam/canary/missing)',
          '[no anchor](/duck-iam/canary/other#nowhere)',
          '[api](/duck-iam/api/engine)',
          '[relative](./gone) [own](#setup-2) [outside](/docs/elsewhere) [auth](/duck-auth/anything)',
          'On the site: https://gentleduck.org/duck-iam/canary/other#nowhere',
          '```ts',
          "const page = '/duck-iam/canary/in-a-fence'",
          '```',
        ].join('\n'),
      },
      { path: `${DOCS}/canary/other.mdx`, site: true, text: '# Other\n\n## Second part\n' },
      {
        path: 'packages/duck-iam/docs/canary.md',
        site: false,
        text: '[file](./TEST-INVENTORY.md) [gone](./nowhere.md) [anchor](./TEST-INVENTORY.md#no-such-heading)',
      },
      {
        path: 'packages/duck-iam/src/canary.ts',
        site: false,
        text: "/** See /duck-iam/canary/missing for more. */\nconst page = '/duck-iam/canary/in-code'\n",
      },
    ]
    const docs = new Docs([...files, ...canary])
    const page = `${DOCS}/canary/index.mdx`
    const other = `${DOCS}/canary/other.mdx`
    expect(canary.flatMap((f) => linkProblems(docs, f))).toEqual([
      `${page}:7: /duck-iam/canary/missing: no such page`,
      `${page}:8: /duck-iam/canary/other#nowhere: no anchor #nowhere on ${other}`,
      `${page}:9: /duck-iam/api/engine: no such page`,
      `${page}:10: ./gone: no such page`,
      `${page}:10: #setup-2: no such anchor`,
      `${page}:10: /docs/elsewhere: absolute link outside /duck-iam`,
      `${page}:11: https://gentleduck.org/duck-iam/canary/other#nowhere: no anchor #nowhere on ${other}`,
      'packages/duck-iam/docs/canary.md:1: ./nowhere.md: no such file',
      'packages/duck-iam/docs/canary.md:1: ./TEST-INVENTORY.md#no-such-heading: no such anchor',
      'packages/duck-iam/src/canary.ts:1: /duck-iam/canary/missing: no such page',
    ])
  })

  it('slugs a heading as GitHub does', () => {
    expect(slug('`iamGuard(engine, action)` and <Badge>new</Badge> [links](/x)')).toBe(
      'iamguardengine-action-and-new-links',
    )
    expect(slug('Snake_case - and déjà vu?')).toBe('snake_case---and-déjà-vu')
    expect([...anchorsIn('# A\n## A\n```md\n## A\n```\n## A')]).toEqual(['a', 'a-1', 'a-2'])
  })
})
