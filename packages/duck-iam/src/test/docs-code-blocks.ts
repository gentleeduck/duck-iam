import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { glob } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'

/**
 * Turns every TypeScript block of the docs into a module, type-checks them all with `tsc` in strict mode against the
 * package source, and runs the ones that compile and need nothing from outside. `docs-code-blocks.test.ts` asserts on
 * what this returns.
 *
 * A page reads like a notebook. A block may use any name an earlier block on the same page imported or declared at
 * its top level, the nearest one winning, and a block whose fence names a file (`title="src/iam.ts"`, or a first line
 * `// lib/engine.ts`) is that file: another block's `import ... from './iam'` reaches the latest version shown before
 * it. The course's chapters are one page in this sense. Past that, only `engine`, `adapter`, `app`, `server` and a
 * builder's `r` and `w` are supplied, as stand-ins (see STAND_INS), and a block that starts with `.when(...)` is hung
 * on a builder (see wrapChains): any other name no earlier block gives is an error the page has to fix.
 *
 * tsc runs over all the blocks at once, a few times: until it gets past the syntax phase, leaving out each block it
 * cannot parse (it reports no type error at all while one file has a syntax error), which also tells which names each
 * block is missing; then once more with those names imported from the earlier blocks that have them. A block that
 * compiles then runs under bun, a process per page, in page order, with an environment of its own (see childEnv).
 *
 * A block that should not compile or run says why in its fence, after the language: `check=<reason>[:<argument>]`.
 * duck-ui's renderer ignores a fence word it does not know, so the marker shows nowhere on the site.
 */

const PKG = join(import.meta.dirname, '../..')
const REPO = join(PKG, '../..')

/** The pages whose blocks are checked, from the repo root. */
export const PAGE_GLOBS = [
  'docs/duck-iam-docs/content/docs/**/*.mdx',
  'packages/duck-iam/README.md',
  'skills/duck-iam/SKILL.md',
] as const
/** api/ is generated from the source and not synced to the site. */
const SKIP_PAGE = /^docs\/duck-iam-docs\/content\/docs\/api\//

/** The reasons a fence may give, and the argument each takes. */
export const REASONS = {
  /** A signature, a type sketch or a piece of the library's own source. Not run; it must not compile, or it needs no marker. */
  excerpt: 'none',
  /** A piece of a program the page does not show whole. Not run; it must not compile, or it needs no marker. */
  fragment: 'none',
  /** Shows a compile error on purpose (`shows-error:TS2345`): it must fail with these codes and no other. Not run. */
  'shows-error': 'ts-codes',
  /** Needs something outside the process to run (`needs-service:redis`): it must compile, and is not run. */
  'needs-service': 'service',
  /**
   * Imports a module the repo does not have (`needs-module:redis`): a package it does not install, or a file of the
   * reader's app that no page shows. Type-checked with what it imports from that module as `any`, so the rest must
   * compile, but for what an `any` brings on (see FROM_ANY); not run.
   */
  'needs-module': 'module',
  /** Throws on purpose (`throws:IAM_SCOPE_INVALID`): it must compile and throw an error with this `code` or name. */
  throws: 'error-code',
} as const
export type TReason = keyof typeof REASONS
export const SERVICES = ['database', 'redis', 'server', 'browser', 'network', 'file-system', 'test-runner'] as const

export interface IMarker {
  reason: TReason
  args: string[]
}

export interface IDocBlock {
  /** Repo-relative path of the page. */
  page: string
  /** 1-based line of the opening fence. */
  line: number
  ext: 'ts' | 'tsx'
  code: string
  /** The file the block is, when its fence or first line names one. */
  path: string | undefined
  marker: IMarker | undefined
  /** Why the marker could not be read, when it could not. */
  markerError: string | undefined
}

export interface ITsError {
  /** 1-based line on the page, or the fence line when the error is in a line the harness added. */
  line: number
  code: string
  message: string
}

export interface IBlockResult {
  block: IDocBlock
  /** `parse` when tsc could not parse the block, so it was left out of the type-check. */
  compiled: 'clean' | 'errors' | 'parse' | 'skipped'
  errors: ITsError[]
  run: 'ok' | 'threw' | 'timeout' | 'skipped' | 'not-run'
  /** Why a block that compiles was not run. */
  notRunWhy?: string
  /** The block itself reaches outside the process: a server, a store, the network or a browser. */
  outside?: boolean
  /** What is wrong with the modules it imports, against its `needs-module` marker or the lack of one. */
  moduleIssue?: string
  thrown?: { code: string; message: string }
}

const FENCE_OPEN = /^(\s*)(`{3,}|~{3,})\s*([\w-]*)(.*)$/
const LANGS: Record<string, 'ts' | 'tsx'> = { ts: 'ts', typescript: 'ts', tsx: 'tsx' }
const FILE_PATH = /^([\w@~.[\]/-]+\.(?:ts|tsx))(?:\s+\(.*\))?$/
const PATH_COMMENT = /^\s*\/\/\s*([\w@~.[\]/-]+\.(?:ts|tsx))\b/

export function parseMarker(meta: string): { marker?: IMarker; error?: string } {
  const words = meta.match(/\bcheck=\S*/g)
  if (!words) return {}
  if (words.length > 1) return { error: 'more than one check= marker' }
  const value = (words[0] ?? '').slice('check='.length)
  const [reason = '', arg] = value.split(':', 2) as [string, string | undefined]
  if (!(reason in REASONS)) return { error: `unknown reason "${reason}"; use one of ${Object.keys(REASONS).join(', ')}` }
  const kind = REASONS[reason as TReason]
  const args = arg === undefined || arg === '' ? [] : arg.split(',')
  if (kind === 'none') {
    if (args.length) return { error: `${reason} takes no argument` }
  } else if (args.length === 0) {
    return { error: `${reason} needs an argument` }
  } else if (kind === 'ts-codes' && !args.every((a) => /^TS\d+$/.test(a))) {
    return { error: `${reason} takes TypeScript error codes such as TS2345` }
  } else if (kind === 'service' && !args.every((a) => (SERVICES as readonly string[]).includes(a))) {
    return { error: `${reason} takes one of ${SERVICES.join(', ')}` }
  } else if (kind === 'error-code' && !args.every((a) => /^[A-Za-z_][\w]*$/.test(a))) {
    return { error: `${reason} takes an error code or class name` }
  } else if (kind === 'module' && !args.every((a) => /^(?:@[\w.-]*\/|~\/)?(?!\.)[\w.-]+(?:\/[\w.-]+)*$/.test(a))) {
    return { error: `${reason} takes a module name such as redis or @/lib/auth, not a relative path` }
  }
  return { marker: { args, reason: reason as TReason } }
}

/** Every ts, tsx and typescript block of one page, dedented by its fence's indent. */
export function extractBlocks(page: string, text: string): IDocBlock[] {
  const lines = text.split('\n')
  const out: IDocBlock[] = []
  for (let i = 0; i < lines.length; i++) {
    const open = FENCE_OPEN.exec(lines[i] ?? '')
    if (!open) continue
    const [, indent = '', fence = '', lang = '', meta = ''] = open
    let j = i + 1
    const body: string[] = []
    for (; j < lines.length; j++) {
      const close = /^\s*(`{3,}|~{3,})\s*$/.exec(lines[j] ?? '')
      if (close?.[1] && close[1][0] === fence[0] && close[1].length >= fence.length) break
      const l = lines[j] ?? ''
      body.push(l.startsWith(indent) ? l.slice(indent.length) : l.trimStart())
    }
    const ext = LANGS[lang.toLowerCase()]
    if (ext) {
      const code = body.join('\n')
      const title = /\btitle=["']([^"']+)["']/.exec(meta)?.[1]
      const path = (title && FILE_PATH.exec(title)?.[1]) || PATH_COMMENT.exec(body[0] ?? '')?.[1]
      const { marker, error } = parseMarker(meta)
      out.push({
        code,
        ext: path?.endsWith('.tsx') ? 'tsx' : path?.endsWith('.ts') ? 'ts' : ext,
        line: i + 1,
        marker,
        markerError: error,
        page,
        path,
      })
    }
    i = j
  }
  return out
}

export async function readPages(): Promise<{ page: string; text: string }[]> {
  const pages: string[] = []
  for (const g of PAGE_GLOBS) for await (const f of glob(g, { cwd: REPO })) if (!SKIP_PAGE.test(f)) pages.push(f)
  return pages.sort().map((page) => ({ page, text: readFileSync(join(REPO, page), 'utf8') }))
}

// --- names ---------------------------------------------------------------------------------------------------------

interface IImportClause {
  /** The import statement for this one name, as it would be written again elsewhere. */
  statement: (spec: string) => string
  spec: string
}

interface IBindings {
  declared: Set<string>
  /** The declared names that are types: interfaces and type aliases. */
  types: Set<string>
  /** Names exported with `export` at their declaration. */
  exported: Set<string>
  imported: Map<string, IImportClause>
}

const DECL = [
  /^(export\s+)?(?:default\s+)?(?:declare\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)/gm,
  /^(export\s+)?(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)/gm,
  /^(export\s+)?(?:declare\s+)?(?:const\s+)?(?:type|interface|enum|namespace)\s+([A-Za-z_$][\w$]*)/gm,
  /^(export\s+)?(?:declare\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)/gm,
]
const DESTRUCTURE = /^(export\s+)?(?:const|let|var)\s+([{[][^=]*?[}\]])\s*(?::[^=]*)?=/gms
const IMPORT = /^import\s+(type\s+)?([^'";]*?)\s+from\s+(['"])([^'"]+)\3/gms

function bindingNames(pattern: string): string[] {
  return pattern
    .replace(/^[{[]|[}\]]$/g, '')
    .split(',')
    .map((part) => {
      const target = part.includes(':') ? (part.split(':').pop() ?? '') : part
      return target.split('=')[0]?.replace(/^\s*\.\.\./, '').trim() ?? ''
    })
    .filter((n) => /^[A-Za-z_$][\w$]*$/.test(n))
}

export function bindingsOf(code: string): IBindings {
  const declared = new Set<string>()
  const types = new Set<string>()
  const exported = new Set<string>()
  const imported = new Map<string, IImportClause>()
  for (const re of DECL)
    for (const m of code.matchAll(re)) {
      if (!m[2]) continue
      declared.add(m[2])
      if (m[1]) exported.add(m[2])
    }
  for (const m of code.matchAll(/^(?:export\s+)?(?:declare\s+)?(?:type|interface)\s+([A-Za-z_$][\w$]*)/gm))
    if (m[1]) types.add(m[1])
  for (const m of code.matchAll(DESTRUCTURE))
    for (const n of bindingNames(m[2] ?? '')) {
      declared.add(n)
      if (m[1]) exported.add(n)
    }
  for (const m of code.matchAll(IMPORT)) {
    const typeOnly = m[1] ? 'type ' : ''
    const clause = (m[2] ?? '').trim()
    const spec = m[4] ?? ''
    const named = /\{([^}]*)\}/s.exec(clause)
    const head = clause.replace(/\{[^}]*\}/s, '').replace(/,\s*$/, '').trim()
    const ns = /^\*\s+as\s+([A-Za-z_$][\w$]*)/.exec(head)
    if (ns?.[1]) imported.set(ns[1], { spec, statement: (s) => `import ${typeOnly}* as ${ns[1]} from '${s}'` })
    else if (/^[A-Za-z_$][\w$]*$/.test(head.replace(/,.*$/, '')) && head !== '') {
      const name = head.replace(/,.*$/, '')
      imported.set(name, { spec, statement: (s) => `import ${typeOnly}${name} from '${s}'` })
    }
    for (const part of named?.[1]?.split(',') ?? []) {
      const p = part.trim()
      if (!p) continue
      const inlineType = /^type\s+/.test(p) ? 'type ' : ''
      const bare = p.replace(/^type\s+/, '')
      const local = bare.split(/\s+as\s+/).pop()?.trim() ?? ''
      if (!/^[A-Za-z_$][\w$]*$/.test(local)) continue
      imported.set(local, { spec, statement: (s) => `import ${typeOnly}{ ${inlineType}${bare} } from '${s}'` })
    }
  }
  return { declared, exported, imported, types }
}

// --- programs ------------------------------------------------------------------------------------------------------

interface IUnit {
  block: IDocBlock
  /** Index in its sequence. */
  index: number
  seq: string
  /** Module file, relative to the work folder, without extension. */
  module: string
  bindings: IBindings
  /** The block's code with its local imports pointed at the module of the file they name. */
  code: string
  /** Modules this one imports from its sequence, by unit. */
  deps: Set<IUnit>
  /** Names it takes from the stand-ins. */
  standIns: Set<string>
  /** A chain fragment, hung on a builder to be type-checked. */
  chain: boolean
  /** The names the file's earlier version had and this block leaves alone, those of them it uses, and that version. */
  carried: { from?: IUnit; names: string[]; used: string[]; types: Set<string> }
}

const LOCAL_SPEC = /((?:from|import)\s*\(?\s*)(['"])((?:\.{1,2}\/|@\/|~\/|src\/)[^'"]*)\2/g

function sequenceOf(page: string): string {
  if (/content\/docs\/course\/chapter-\d+\.mdx$/.test(page)) return 'course'
  return page
    .replace(/^docs\/duck-iam-docs\/content\/docs\//, 'site/')
    .replace(/\.mdx?$/, '')
    .replace(/[^\w-]+/g, '_')
}

function orderKey(b: IDocBlock): [number, number] {
  const chapter = /chapter-(\d+)\.mdx$/.exec(b.page)
  return [chapter ? Number(chapter[1]) : 0, b.line]
}

/** The unit of the file a local import names, as of unit `at`: the latest version before it, else the first after. */
function resolveLocal(spec: string, seq: IUnit[], at: number): IUnit | undefined {
  let tail = spec
  for (;;) {
    const next = tail.replace(/^(\.\.\/|\.\/|@\/|~\/)/, '')
    if (next === tail) break
    tail = next
  }
  tail = tail.replace(/\.(ts|tsx|js|jsx)$/, '').replace(/\/index$/, '')
  const matches = (u: IUnit) => {
    const p = u.block.path?.replace(/\.(ts|tsx)$/, '').replace(/\/index$/, '')
    return p !== undefined && (p === tail || p.endsWith(`/${tail}`) || p === `src/${tail}`)
  }
  for (let i = at - 1; i >= 0; i--) if (seq[i] && matches(seq[i] as IUnit)) return seq[i]
  for (let i = at + 1; i < seq.length; i++) if (seq[i] && matches(seq[i] as IUnit)) return seq[i]
  return undefined
}

function unitsOf(blocks: IDocBlock[]): IUnit[] {
  const bySeq = new Map<string, IDocBlock[]>()
  for (const b of blocks) {
    const s = sequenceOf(b.page)
    bySeq.set(s, [...(bySeq.get(s) ?? []), b])
  }
  const units: IUnit[] = []
  for (const [seq, list] of bySeq) {
    list.sort((a, b) => {
      const [ca, la] = orderKey(a)
      const [cb, lb] = orderKey(b)
      return ca - cb || la - lb
    })
    const seqUnits = list.map((block, index): IUnit => {
      const chapter = /chapter-(\d+)\.mdx$/.exec(block.page)?.[1]
      return {
        bindings: bindingsOf(block.code),
        block,
        code: block.code,
        carried: { names: [], types: new Set(), used: [] },
        chain: false,
        deps: new Set(),
        index,
        standIns: new Set(),
        module: `${seq}/${chapter ? `c${chapter}-` : ''}L${block.line}`,
        seq,
      }
    })
    for (const u of seqUnits) {
      const wrapped = wrapChains(u.block.code)
      if (wrapped !== undefined) u.chain = true
      u.code = (wrapped ?? u.block.code).replace(LOCAL_SPEC, (all, pre: string, q: string, spec: string) => {
        const target = resolveLocal(spec, seqUnits, u.index)
        if (!target) return all
        u.deps.add(target)
        return `${pre}${q}./${target.module.split('/').pop()}${q}`
      })
    }
    units.push(...seqUnits)
  }
  return units
}

/**
 * Stand-ins for the objects nearly every page calls "your engine", "your adapter", "your app" or "your server" without
 * building one.
 * A block that uses one is type-checked against it and not run, since what it would do depends on the app's data.
 */
const STAND_INS: Record<string, string> = {
  '__stand-ins/engine': [
    "import { IamEngine } from '@gentleduck/iam'",
    "import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'",
    'export const adapter = new IamMemoryAdapter()',
    "export const engine = new IamEngine({ adapter, mode: 'development' })",
  ].join('\n'),
  '__stand-ins/express': ["import express from 'express'", 'export const app = express()'].join('\n'),
  '__stand-ins/hono': ["import { Hono } from 'hono'", 'export const app = new Hono()'].join('\n'),
  '__stand-ins/server': ["import { createServer } from 'node:http'", 'export const server = createServer()'].join('\n'),
  // The builder a `.rule((r) => ...)` or `.when((w) => ...)` callback is handed, for a block that shows its body.
  '__stand-ins/builders': [
    "import { defineRule, when } from '@gentleduck/iam'",
    "export const r = defineRule('stand-in')",
    'export const w = when()',
  ].join('\n'),
}

/** The stand-in module for a name, if it has one. `app` is Hono or Express by the block's imports, else its page's. */
function standInFor(name: string, u: IUnit, seq: IUnit[]): string | undefined {
  if (name === 'engine' || name === 'adapter') return '__stand-ins/engine'
  if (name === 'r' || name === 'w') return '__stand-ins/builders'
  if (name === 'server') return '__stand-ins/server'
  if (name !== 'app') return undefined
  const imports = (units: IUnit[], pkg: string) =>
    units.some((x) => [...x.bindings.imported.values()].some((i) => i.spec === pkg || i.spec.endsWith(`/server/${pkg}`)))
  for (const pkg of ['hono', 'express']) if (imports([u], pkg)) return `__stand-ins/${pkg}`
  const page = seq[0]?.block.page ?? ''
  if (imports(seq, 'hono') || /hono/.test(page)) return '__stand-ins/hono'
  if (imports(seq, 'express') || /express/.test(page)) return '__stand-ins/express'
  return undefined
}

/** The builder a chain fragment's first method belongs to. */
const CHAIN_RECEIVER: Record<string, string> = { algorithm: '__policy()', rule: '__policy()', target: '__policy()' }
const CHAIN_TAIL = [
  "import { definePolicy as __definePolicy, defineRule as __defineRule } from '@gentleduck/iam'",
  "function __policy() { return __definePolicy('fragment') }",
  "function __rule() { return __defineRule('fragment') }",
]

/**
 * A block that starts with `.when(...)` or `.rule(...)` is the tail of a builder chain the page does not show whole.
 * Each such line, at the start of the block or after a blank or comment line, gets a builder in front of it on the
 * same line, so the chain is type-checked where it stands. It is not run.
 */
function wrapChains(code: string): string | undefined {
  const lines = code.split('\n')
  const first = lines.find((l) => l.trim() && !/^\s*(\/\/|\/\*|\*)/.test(l))
  if (!first || !/^\.[A-Za-z]/.test(first)) return undefined
  let fresh = true
  const out = lines.map((l) => {
    if (!l.trim() || /^\s*\/\//.test(l)) {
      fresh = true
      return l
    }
    const m = /^\.([A-Za-z]\w*)/.exec(l)
    const wrapped = m && fresh ? `${CHAIN_RECEIVER[m[1] ?? ''] ?? '__rule()'}${l}` : l
    fresh = false
    return wrapped
  })
  return out.join('\n')
}

/**
 * The blocks another may take names from. An excerpt's declarations are sketches, not code, and a block that shows an
 * error is wrong on purpose; a fragment is a piece of a real program, so what it declares is real.
 */
const PROVIDES = new Set<TReason | undefined>([undefined, 'fragment', 'needs-service', 'needs-module', 'throws'])

/**
 * For each name a unit is missing, the import that brings it from the nearest earlier unit that has it, else, for a
 * type, the nearest later one (a reference page may show a type below its first use), else a stand-in.
 */
function contextImports(u: IUnit, missing: Set<string>, seq: IUnit[], inProgram: Set<IUnit>): string[] {
  const out: string[] = []
  const usable = (c: IUnit) => inProgram.has(c) && PROVIDES.has(c.block.marker?.reason)
  for (const name of [...missing].sort()) {
    if (u.bindings.declared.has(name) || u.bindings.imported.has(name)) continue
    const p =
      seq
        .slice(0, u.index)
        .reverse()
        .find((c) => usable(c) && (c.bindings.declared.has(name) || c.bindings.imported.has(name))) ??
      seq.slice(u.index + 1).find((c) => usable(c) && c.bindings.types.has(name))
    const imp = p?.bindings.imported.get(name)
    if (p && !imp) {
      out.push(`import { ${name} } from './${p.module.split('/').pop()}'`)
      u.deps.add(p)
    } else if (p && imp) {
      // A local specifier names the file as of the provider, which unitsOf rewrote in the provider's code alone.
      const target = /^(?:\.{1,2}\/|@\/|~\/|src\/)/.test(imp.spec) ? resolveLocal(imp.spec, seq, p.index) : undefined
      if (target) u.deps.add(target)
      out.push(imp.statement(target ? `./${target.module.split('/').pop()}` : imp.spec))
    } else {
      const standIn = standInFor(name, u, seq)
      if (standIn) {
        out.push(`import { ${name} } from '../${standIn}'`)
        u.standIns.add(name)
      }
    }
  }
  return out
}

/**
 * A titled block often shows only the part of a file that changes, such as the course's next step in `src/access.ts`.
 * The rest of the file stays as it was: the names its earlier version had and this block does not bind stay exported,
 * from that version, and are in scope where the block uses them, ahead of a global of the same name such as the DOM's
 * `Document`. A name the block was found missing is left to contextImports. Run in sequence order, so the earlier
 * version's own carried names are known.
 */
function carry(u: IUnit, seq: IUnit[], inProgram: Set<IUnit>, missing: Set<string>): void {
  const path = u.block.path
  if (!path) return
  const from = seq
    .slice(0, u.index)
    .reverse()
    .find((c) => c.block.path === path && inProgram.has(c) && PROVIDES.has(c.block.marker?.reason))
  if (!from) return
  const names = [...from.bindings.declared, ...from.carried.names].filter(
    (n) => !u.bindings.declared.has(n) && !u.bindings.imported.has(n),
  )
  if (!names.length) return
  const code = codeOnly(u.block.code)
  const sorted = [...new Set(names)].sort()
  const used = sorted.filter((n) => !missing.has(n) && new RegExp(`(?<![\\w$.])${n.replace(/\$/g, '\\$')}(?![\\w$])`).test(code))
  // The types among them, named as types, since a runtime that strips types cannot tell what `export { T }` is.
  const types = new Set(sorted.filter((n) => from.bindings.types.has(n) || from.carried.types.has(n)))
  u.carried = { from, names: sorted, types, used }
  u.deps.add(from)
}

function moduleSource(u: IUnit, extra: string[]): string {
  const exportable = [...u.bindings.declared].filter((n) => !u.bindings.exported.has(n))
  const tail = [...extra, ...(u.chain ? CHAIN_TAIL : [])]
  if (exportable.length) tail.push(`export { ${exportable.sort().join(', ')} }`)
  const from = u.carried.from && `./${u.carried.from.module.split('/').pop()}`
  const named = (names: string[]) => names.map((n) => (u.carried.types.has(n) ? `type ${n}` : n)).join(', ')
  if (from && u.carried.used.length) tail.push(`import { ${named(u.carried.used)} } from '${from}'`)
  if (from) tail.push(`export { ${named(u.carried.names)} } from '${from}'`)
  tail.push('export {}')
  return `${u.code}\n${tail.join('\n')}\n`
}

function tsconfigFor(files: string[]): string {
  const raw: unknown = JSON.parse(readFileSync(join(PKG, 'package.json'), 'utf8'))
  const exportsMap = (raw as { exports: Record<string, unknown> }).exports
  const paths: Record<string, string[]> = {}
  for (const key of Object.keys(exportsMap)) {
    const spec = key === '.' ? '@gentleduck/iam' : `@gentleduck/iam/${key.slice(2)}`
    paths[spec] = [join(PKG, key === '.' ? 'src/index.ts' : `src/${key.slice(2)}/index.ts`)]
  }
  return JSON.stringify(
    {
      compilerOptions: {
        allowImportingTsExtensions: true,
        emitDecoratorMetadata: true,
        experimentalDecorators: true,
        jsx: 'react-jsx',
        lib: ['es2023', 'dom', 'dom.iterable'],
        module: 'esnext',
        moduleDetection: 'force',
        moduleResolution: 'bundler',
        noEmit: true,
        noErrorTruncation: true,
        paths,
        resolveJsonModule: true,
        skipLibCheck: true,
        strict: true,
        target: 'es2022',
        types: ['node'],
      },
      files,
    },
    null,
    1,
  )
}

const TSC = join(dirname(createRequire(join(PKG, 'package.json')).resolve('typescript/package.json')), 'bin/tsc')

/**
 * The whole environment a child gets: no variable of the caller's, so a doc block never sees a token CI holds. A block
 * that needs another variable gets it here, with a made-up value.
 */
function childEnv(work: string): NodeJS.ProcessEnv {
  const home = join(work, '__home')
  const tmp = join(work, '__tmp')
  mkdirSync(home, { recursive: true })
  mkdirSync(tmp, { recursive: true })
  return { DOCKER_HOST: 'unix:///dev/null', HOME: home, NODE_ENV: 'test', PATH: process.env.PATH ?? '', TMPDIR: tmp }
}

function runProcess(
  cmd: string,
  args: string[],
  cwd: string,
  timeoutMs: number,
): Promise<{ code: number | null; stdout: string; stderr: string; timedOut: boolean }> {
  return new Promise((resolveExec) => {
    const child = spawn(cmd, args, {
      cwd,
      env: childEnv(cwd),
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      child.kill('SIGKILL')
    }, timeoutMs)
    child.stdout.on('data', (d: Buffer) => {
      stdout += d.toString()
    })
    child.stderr.on('data', (d: Buffer) => {
      stderr += d.toString()
    })
    child.on('error', (error) => {
      clearTimeout(timer)
      resolveExec({ code: -1, stderr: String(error), stdout, timedOut })
    })
    child.on('close', (code) => {
      clearTimeout(timer)
      resolveExec({ code, stderr, stdout, timedOut })
    })
  })
}

interface IRawError {
  file: string
  line: number
  code: string
  message: string
}

async function tsc(work: string, files: string[]): Promise<IRawError[]> {
  writeFileSync(join(work, 'tsconfig.json'), tsconfigFor(files))
  const res = await runProcess(process.execPath, [TSC, '-p', 'tsconfig.json', '--pretty', 'false'], work, 300_000)
  if (res.timedOut) throw new Error('tsc took more than 5 minutes')
  const out: IRawError[] = []
  for (const line of res.stdout.split('\n')) {
    const m = /^(.+?)\((\d+),(\d+)\): error (TS\d+): (.*)$/.exec(line)
    if (m) out.push({ code: m[4] ?? '', file: m[1] ?? '', line: Number(m[2]), message: m[5] ?? '' })
    else if (line.startsWith('  ') && out.length) {
      const last = out[out.length - 1] as IRawError
      last.message += ` ${line.trim()}`
    } else if (line.trim() && !/^Found \d+ error/.test(line)) {
      throw new Error(`tsc printed a line the harness does not read: ${line}`)
    }
  }
  if (res.code !== 0 && out.length === 0) throw new Error(`tsc failed: ${res.stderr || res.stdout}`)
  return out
}

/**
 * What the parser reports: TS1xxx, a JSX tree with no single parent (TS2657) and JSX tag errors (TS17xxx). tsc reports
 * no other error at all while any file has one. Past that phase, a TS1xxx error is a grammar error from the checker.
 */
const isSyntax = (code: string) => /^TS(1\d{3}|2657|17\d{3})$/.test(code)
const MISSING_NAME = new Set(['TS2304', 'TS2552', 'TS18004', 'TS2503'])
/** What an `any` brings on: a parameter or binding with an implicit `any`, and type arguments to an untyped call. */
const FROM_ANY = new Set(['TS7006', 'TS7031', 'TS2347'])

function fileOf(u: IUnit) {
  return `${u.module}.${u.block.ext}`
}

function writeUnits(work: string, units: IUnit[], extras: Map<IUnit, string[]>) {
  for (const u of units) {
    const file = join(work, fileOf(u))
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, moduleSource(u, extras.get(u) ?? []))
  }
}

function errorsByUnit(raw: IRawError[], units: IUnit[]): Map<IUnit, IRawError[]> {
  const byFile = new Map(units.map((u) => [fileOf(u), u]))
  const out = new Map<IUnit, IRawError[]>()
  for (const e of raw) {
    const u = byFile.get(e.file)
    if (!u) continue
    out.set(u, [...(out.get(u) ?? []), e])
  }
  return out
}

/**
 * Code that needs something outside the process to run, so a block with it and no `needs-service` marker fails
 * instead of being run. A filter that sends such blocks to their marker, not a security boundary: the pages are repo
 * content reviewed like tests, and the child that runs them gets only the environment `childEnv` builds.
 */
export const OUTSIDE = new RegExp(
  [
    /\.listen\(|\bserve\(|createServer\(|NestFactory\.|bootstrap\(/.source,
    /new (?:Redis|IORedis|Pool|PrismaClient|Kafka)\(|createClient\(|\bpostgres\(|createConnection\(|\.connect\(/.source,
    /\bfetch\(|IamHttpAdapter\(|(?<![\w$.])(?:document|window)\.|localStorage|createRoot\(|\bmount\(/.source,
    /process\.exit\(|child_process|\bspawn\(/.source,
  ].join('|'),
)

/**
 * The block's code with its comments dropped and the text of its strings blanked, so `OUTSIDE` reads only code: a
 * `//` inside a string is not a comment, and `'document.read'` is not the DOM. A `${...}` in a template is code. A
 * regex literal is read as code, so a quote inside one can throw the rest of the line off; no page has one.
 * `keepQuoted` keeps the text of quoted strings, for reading import specifiers.
 */
export function codeOnly(code: string, keepQuoted = false): string {
  let out = ''
  let i = 0
  // Each open template literal, and the brace depth its current `${` started at.
  const templates: number[] = []
  let depth = 0
  while (i < code.length) {
    const c = code[i] as string
    const next = code[i + 1]
    if (c === '/' && next === '/') {
      while (i < code.length && code[i] !== '\n') i++
    } else if (c === '/' && next === '*') {
      const end = code.indexOf('*/', i + 2)
      i = end === -1 ? code.length : end + 2
      out += ' '
    } else if (c === "'" || c === '"') {
      const start = i++
      while (i < code.length && code[i] !== c && code[i] !== '\n') i += code[i] === '\\' ? 2 : 1
      i++
      out += keepQuoted ? code.slice(start, i) : `${c}${c}`
    } else if (c === '`' || (c === '}' && templates.length && templates[templates.length - 1] === depth)) {
      // A template's text, from its opening backtick or the end of a `${...}`, to its end or the next `${`.
      if (c === '}') templates.pop()
      out += c
      i++
      for (;;) {
        if (i >= code.length) break
        if (code[i] === '\\') i += 2
        else if (code[i] === '`') {
          out += '`'
          i++
          break
        } else if (code[i] === '$' && code[i + 1] === '{') {
          templates.push(depth)
          out += '${'
          i += 2
          break
        } else i++
      }
    } else {
      if (c === '{') depth++
      else if (c === '}') depth--
      out += c
      i++
    }
  }
  return out
}

/** Every module a block imports, as written. */
function importsOf(code: string): Set<string> {
  return new Set([...codeOnly(code, true).matchAll(/(?:\bfrom|\bimport)\s*\(?\s*(['"])([^'"]+)\1/g)].map((m) => m[2] ?? ''))
}

/**
 * A declaration for each module a needs-module marker names, with every name a marked block imports from it as `any`,
 * a value and a type both, the type taking up to four type arguments. A bare `declare module` would type the values
 * only, so `import type { Db } from 'mongodb'` could not annotate anything.
 */
function absentDeclarations(absent: Set<string>, units: IUnit[]): string {
  const names = new Map<string, Set<string>>([...absent].map((m) => [m, new Set<string>()]))
  for (const u of units) {
    if (u.block.marker?.reason !== 'needs-module') continue
    for (const m of codeOnly(u.block.code, true).matchAll(/\bimport\s+(?:type\s+)?([^'";]*?)\s*from\s*(['"])([^'"]+)\2/g)) {
      const [, clause = '', , spec = ''] = m
      const into = names.get(spec)
      if (!into) continue
      const braces = /\{([^}]*)\}/.exec(clause)?.[1]
      for (const part of braces?.split(',') ?? []) {
        const name = part.trim().replace(/^type\s+/, '').split(/\s+as\s+/)[0]
        if (name) into.add(name)
      }
      if (/^\s*[A-Za-z_$][\w$]*\s*(,|$)/.test(clause)) into.add('default')
    }
  }
  const params = '<A = any, B = any, C = any, D = any>'
  return [...names]
    .map(([m, set]) => {
      const lines = [...set].sort().map((n) =>
        n === 'default'
          ? `  const __default: any\n  type __default${params} = any\n  export default __default`
          : `  export const ${n}: any\n  export type ${n}${params} = any`,
      )
      return `declare module '${m}' {\n${lines.join('\n')}\n}\n`
    })
    .join('')
}

/** Whether a module resolves without a marker: the package itself, an installed package, or a file a page shows. */
function resolves(spec: string, u: IUnit, seq: IUnit[]): boolean {
  if (spec === '@gentleduck/iam' || spec.startsWith('@gentleduck/iam/')) return true
  if (/^(?:@\/|~\/|src\/)/.test(spec)) return resolveLocal(spec, seq, u.index) !== undefined
  const name = spec.startsWith('@') ? spec.split('/').slice(0, 2).join('/') : (spec.split('/')[0] ?? spec)
  const types = `@types/${name.replace(/^@/, '').replace('/', '__')}`
  return [PKG, REPO].some((d) => existsSync(join(d, 'node_modules', name)) || existsSync(join(d, 'node_modules', types)))
}

function moduleIssue(u: IUnit, seq: IUnit[], absent: Set<string>): string | undefined {
  const m = u.block.marker
  const imports = importsOf(u.block.code)
  if (m?.reason === 'needs-module') {
    for (const spec of m.args) {
      if (!imports.has(spec)) return `does not import ${spec}, which its check=needs-module marker names`
      if (resolves(spec, u, seq)) return `${spec} resolves here, so it needs no check=needs-module marker`
    }
    return undefined
  }
  // An excerpt or a fragment is not held to compile, so a module typed for another block changes nothing for it.
  if (m?.reason === 'excerpt' || m?.reason === 'fragment') return undefined
  // `@/lib/engine` can be absent on one page and a titled file on the next, so the absent set alone does not decide.
  for (const spec of imports)
    if (absent.has(spec) && !resolves(spec, u, seq))
      return `imports ${spec}, which the repo does not have; mark it check=needs-module:${spec}`
  return undefined
}

export interface ICheckOptions {
  /** Pages checked with the real ones, as the test's canary page is. */
  extraPages?: { page: string; text: string }[]
  /** Keep the work folder, to look at what tsc saw. */
  keep?: boolean
  /** Type-check only. */
  run?: boolean
}

export async function checkDocs(options: ICheckOptions = {}): Promise<{
  results: IBlockResult[]
  work: string
  timings: Record<string, number>
}> {
  const timings: Record<string, number> = {}
  const t0 = performance.now()
  const pages = [...(await readPages()), ...(options.extraPages ?? [])]
  const units = unitsOf(pages.flatMap(({ page, text }) => extractBlocks(page, text)))
  const bySeq = new Map<string, IUnit[]>()
  for (const u of units) bySeq.set(u.seq, [...(bySeq.get(u.seq) ?? []), u])

  const cacheDir = join(PKG, 'node_modules/.cache')
  mkdirSync(cacheDir, { recursive: true })
  const work = mkdtempSync(join(cacheDir, 'docs-code-blocks-'))
  try {
    for (const [file, source] of Object.entries(STAND_INS)) {
      mkdirSync(join(work, dirname(file)), { recursive: true })
      writeFileSync(join(work, `${file}.ts`), `${source}\n`)
    }
    // The modules a needs-module marker names, as `any`. The declarations are global, so a block that imports one
    // and is not marked fails below rather than compile against them.
    const absent = new Set(units.flatMap((u) => (u.block.marker?.reason === 'needs-module' ? u.block.marker.args : [])))
    writeFileSync(join(work, '__absent.d.ts'), absentDeclarations(absent, units))
    const standInFiles = [...Object.keys(STAND_INS).map((f) => `${f}.ts`), '__absent.d.ts']
    // Pass 1: every block alone, until tsc gets past the syntax phase; a block it cannot parse is left out.
    const all = units.filter((u) => !u.block.markerError)
    writeUnits(work, all, new Map())
    const unparsed = new Map<IUnit, IRawError[]>()
    let parsed = all
    let raw: IRawError[]
    for (let round = 1; ; round++) {
      raw = await tsc(work, [...standInFiles, ...parsed.map(fileOf)])
      timings[`tsc1.${round}`] = performance.now() - t0
      if (!raw.length || !raw.every((e) => isSyntax(e.code))) break
      const bad = errorsByUnit(raw, parsed)
      if (bad.size === 0) throw new Error(`tsc stopped at a syntax error outside the blocks: ${raw[0]?.message}`)
      for (const [u, errs] of bad) unparsed.set(u, errs)
      parsed = parsed.filter((u) => !bad.has(u))
    }
    // Pass 2: each block with the names it is missing, from the earlier blocks of its page.
    const inProgram = new Set(parsed)
    const extras = new Map<IUnit, string[]>()
    const missing = new Map<IUnit, Set<string>>()
    for (const [u, errs] of errorsByUnit(raw, parsed))
      for (const e of errs) {
        if (!MISSING_NAME.has(e.code)) continue
        const name = /'([A-Za-z_$][\w$]*)'/.exec(e.message)?.[1]
        if (name) missing.set(u, (missing.get(u) ?? new Set()).add(name))
      }
    for (const [u, names] of missing) extras.set(u, contextImports(u, names, bySeq.get(u.seq) ?? [], inProgram))
    for (const seq of bySeq.values()) for (const u of seq) carry(u, seq, inProgram, missing.get(u) ?? new Set())
    writeUnits(work, parsed, extras)
    raw = extras.size || parsed.some((u) => u.carried.from) ? await tsc(work, [...standInFiles, ...parsed.map(fileOf)]) : raw
    timings.tsc2 = performance.now() - t0
    // An import the harness added cannot fail to parse, so this pass got past the syntax phase as the last did.
    if (raw.length && raw.every((e) => isSyntax(e.code)) && raw.some((e) => !/^TS1\d{3}$/.test(e.code)))
      throw new Error(`tsc stopped at the syntax phase in the last pass: ${raw[0]?.file} ${raw[0]?.message}`)
    const finalErrors = errorsByUnit(raw, parsed)

    const results = new Map<IUnit, IBlockResult>()
    for (const u of units) {
      const r: IBlockResult = { block: u.block, compiled: 'clean', errors: [], run: 'not-run' }
      if (u.block.markerError) r.compiled = 'skipped'
      else if (unparsed.has(u)) {
        r.compiled = 'parse'
        r.errors = (unparsed.get(u) ?? []).map((e) => toPageError(u, e))
      } else {
        // A callback or a type argument handed to the absent module's `any` has no type to meet: not the page's error.
        const errs = (finalErrors.get(u) ?? []).filter(
          (e) => u.block.marker?.reason !== 'needs-module' || !FROM_ANY.has(e.code),
        )
        r.compiled = errs.length ? 'errors' : 'clean'
        r.errors = errs.map((e) => toPageError(u, e))
      }
      r.moduleIssue = moduleIssue(u, bySeq.get(u.seq) ?? [], absent)
      results.set(u, r)
    }
    // Run: blocks that compile and need nothing from outside, a sequence per process, in page order.
    const runnable = new Set<IUnit>()
    const blocked = new Map<IUnit, string>()
    const canRun = (u: IUnit, seen = new Set<IUnit>()): string | undefined => {
      const root = seen.size === 0
      if (seen.has(u)) return undefined
      seen.add(u)
      const r = results.get(u)
      const m = u.block.marker?.reason
      if (r?.compiled !== 'clean') return 'does not compile'
      if (m && (m !== 'throws' || !root)) return `marked ${m}`
      if (OUTSIDE.test(codeOnly(u.block.code))) {
        r.outside = true
        return 'reaches outside the process'
      }
      if (u.standIns.size) return `uses the stand-in ${[...u.standIns].join(', ')}`
      if (u.chain) return 'a chain fragment'
      for (const d of u.deps) {
        const why = canRun(d, seen)
        if (why) return `uses ${d.block.page}:${d.block.line}, which ${why === 'does not compile' ? why : `is ${why}`}`
      }
      return undefined
    }
    for (const u of units) {
      const r = results.get(u)
      if (r?.compiled !== 'clean') continue
      const why = canRun(u)
      if (why) blocked.set(u, why)
      else runnable.add(u)
    }
    timings.prepareRun = performance.now() - t0
    const runs =
      options.run === false
        ? new Map<string, IRunOutcome>()
        : await runSequences(work, [...bySeq.values()].map((seq) => seq.filter((u) => runnable.has(u))))
    timings.run = performance.now() - t0
    for (const u of units) {
      const r = results.get(u)
      if (!r) continue
      const why = blocked.get(u)
      if (why) {
        r.run = 'skipped'
        r.notRunWhy = why
        continue
      }
      const outcome = runs.get(fileOf(u))
      if (!outcome) continue
      r.run = outcome.status
      if (outcome.error) r.thrown = outcome.error
    }
    return { results: units.map((u) => results.get(u) as IBlockResult), timings, work }
  } finally {
    if (!options.keep) rmSync(work, { force: true, recursive: true })
  }
}

function toPageError(u: IUnit, e: IRawError): ITsError {
  const own = u.block.code.split('\n').length
  return {
    code: e.code,
    line: e.line <= own ? u.block.line + e.line : u.block.line,
    message: e.line <= own ? e.message : `(in the context the harness added) ${e.message}`,
  }
}

interface IRunOutcome {
  status: 'ok' | 'threw' | 'timeout'
  error?: { code: string; message: string }
}

const RUNNER = `
const [resultFile, ...mods] = process.argv.slice(2)
const fs = await import('node:fs')
const results = {}
let current
const describe = (e) => ({ code: String((e && (e.code || e.name)) || typeof e), message: String((e && e.message) || e).slice(0, 500) })
process.on('unhandledRejection', (e) => { if (current && !results[current].error) results[current] = { status: 'threw', error: describe(e) } })
process.on('uncaughtException', (e) => { if (current && !results[current].error) results[current] = { status: 'threw', error: describe(e) } })
for (const k of ['log', 'info', 'warn', 'error', 'debug', 'table', 'dir']) console[k] = () => {}
for (const m of mods) {
  current = m
  results[m] = { status: 'ok' }
  let timer
  try {
    await Promise.race([import('./' + m), new Promise((_, rej) => { timer = setTimeout(() => rej(Object.assign(new Error('timed out'), { code: '__timeout__' })), 10000) })])
  } catch (e) {
    results[m] = e && e.code === '__timeout__' ? { status: 'timeout' } : { status: 'threw', error: describe(e) }
  }
  clearTimeout(timer)
  await new Promise((r) => setTimeout(r, 20))
  fs.writeFileSync(resultFile, JSON.stringify(results))
}
process.exit(0)
`

async function runSequences(work: string, seqs: IUnit[][]): Promise<Map<string, IRunOutcome>> {
  writeFileSync(join(work, 'runner.mjs'), RUNNER)
  const out = new Map<string, IRunOutcome>()
  const queue = seqs.filter((s) => s.length)
  let n = 0
  const worker = async () => {
    for (;;) {
      const seq = queue.shift()
      if (!seq) return
      const resultFile = join(work, `run-${n++}.json`)
      const files = seq.map(fileOf)
      const res = await runProcess('bun', ['--no-install', 'runner.mjs', resultFile, ...files], work, 60_000)
      const got: Record<string, IRunOutcome> = existsSync(resultFile)
        ? (JSON.parse(readFileSync(resultFile, 'utf8')) as Record<string, IRunOutcome>)
        : {}
      for (const f of files) {
        const o = got[f]
        if (o) out.set(f, o)
        else
          out.set(f, {
            error: { code: res.timedOut ? 'timeout' : 'crash', message: res.stderr.slice(0, 500) },
            status: res.timedOut ? 'timeout' : 'threw',
          })
      }
    }
  }
  await Promise.all([worker(), worker(), worker(), worker()])
  return out
}

/** What is wrong with each block, as `page:line: why`; empty when every block compiles, runs or says why not. */
export function failuresOf(results: IBlockResult[]): string[] {
  const out: string[] = []
  for (const r of results) {
    const at = `${r.block.page}:${r.block.line}`
    const m = r.block.marker
    const first = r.errors[0]
    const firstError = first ? `${first.code} at line ${first.line}: ${first.message}` : 'no error reported'
    if (r.block.markerError) {
      out.push(`${at}: the check= marker is wrong: ${r.block.markerError}`)
      continue
    }
    if (r.moduleIssue) {
      out.push(`${at}: ${r.moduleIssue}`)
      continue
    }
    if (m?.reason === 'excerpt' || m?.reason === 'fragment') {
      if (r.compiled === 'clean') out.push(`${at}: compiles, so it needs no check=${m.reason} marker`)
      continue
    }
    if (r.compiled === 'parse') {
      out.push(`${at}: does not parse: ${firstError}`)
      continue
    }
    if (m?.reason === 'shows-error') {
      if (r.compiled === 'clean') {
        out.push(`${at}: compiles, but its marker says it shows ${m.args.join(', ')}`)
        continue
      }
      const codes = [...new Set(r.errors.map((e) => e.code))]
      const absent = m.args.filter((c) => !codes.includes(c))
      const other = r.errors.find((e) => !m.args.includes(e.code))
      if (absent.length) out.push(`${at}: does not show ${absent.join(', ')}; it shows ${codes.join(', ')}`)
      else if (other) out.push(`${at}: also fails with ${other.code} at line ${other.line}: ${other.message}`)
      continue
    }
    if (r.compiled === 'errors') {
      out.push(`${at}: ${firstError}`)
      continue
    }
    if (r.outside && !m) {
      out.push(`${at}: reaches outside the process when run; mark it check=needs-service:<${SERVICES.join('|')}>`)
      continue
    }
    if (m?.reason === 'throws') {
      if (r.run === 'threw' && r.thrown && m.args.includes(r.thrown.code)) continue
      if (r.run === 'threw') out.push(`${at}: throws ${r.thrown?.code} (${r.thrown?.message}), not ${m.args.join(', ')}`)
      else if (r.run === 'ok') out.push(`${at}: does not throw ${m.args.join(', ')}`)
      else if (r.run === 'timeout') out.push(`${at}: did not finish in 10 seconds`)
      else if (r.run === 'skipped') out.push(`${at}: is marked throws but cannot run: ${r.notRunWhy}`)
      continue
    }
    if (r.run === 'threw') out.push(`${at}: throws ${r.thrown?.code}: ${r.thrown?.message}`)
    if (r.run === 'timeout') out.push(`${at}: did not finish in 10 seconds`)
  }
  return out
}
