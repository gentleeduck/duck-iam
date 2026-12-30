import { beforeAll, describe, expect, it } from 'vitest'
import {
  checkDocs,
  codeOnly,
  extractBlocks,
  failuresOf,
  type IBlockResult,
  OUTSIDE,
  parseMarker,
} from '../test/docs-code-blocks'

// Every TypeScript block of the site pages, the README and the skill compiles against the package source in strict
// mode, and runs when it needs nothing from outside, or its fence says why not. See ../test/docs-code-blocks.ts for how
// a page's blocks see one another and what the check= markers mean.

/** Blocks the harness must catch, checked in the same tsc run as the real pages. */
const CANARY_PAGE = 'canary/page.mdx'
// A page with its own `@/lib/canary-local`, which the canary page marks absent there.
const OTHER_PAGE = 'canary/other.mdx'
const OTHER = [
  '```ts',
  '// lib/canary-local.ts',
  'export const local = 1',
  '```',
  '```ts',
  "import { local } from '@/lib/canary-local'",
  'if (local !== 1) throw new Error(`local is ${local}`)',
  '```',
].join('\n')
const CANARY = [
  '```ts',
  "const wrong: number = 'one'",
  '```',
  '```ts check=shows-error:TS2322',
  'const right: number = 1',
  '```',
  '```ts check=shows-error:TS2322',
  "const shown: number = 'one'",
  '```',
  '```ts title="src/greeting.ts"',
  "export const greeting = 'hi'",
  'const tally = 1',
  '```',
  '```ts',
  "import { greeting } from './greeting'",
  'greeting.toUpperCase() + String(tally)',
  '```',
  '```ts',
  "throw Object.assign(new Error('on purpose'), { code: 'CANARY' })",
  '```',
  '```ts check=throws:CANARY',
  "throw Object.assign(new Error('on purpose'), { code: 'CANARY' })",
  '```',
  '```ts check=throws:CANARY',
  'const calm = 1',
  '```',
  '```ts check=excerpt',
  'const whole = 1',
  '```',
  '```ts check=excerpt',
  'can(subjectId: string): Promise<boolean>',
  '```',
  '```ts check=bogus',
  'const odd = 1',
  '```',
  '```ts',
  "await engine.can('alice', 'read', { type: 'post', attributes: {} })",
  '```',
  '```ts',
  "import { createServer } from 'node:http'",
  'createServer().listen(0)',
  '```',
  '```ts',
  "const home = 'http://localhost:3000 // not a comment'; await fetch(home)",
  '```',
  '```ts',
  "const action = 'document.read'",
  'if (process.env.DOCS_CANARY_SECRET !== undefined) throw new Error(`${action} saw the caller environment`)',
  '```',
  '```ts',
  ".when((w) => w.attr('tier', 'equals', 'pro'))",
  '```',
  '```ts check=needs-module:canary-absent-package,@/lib/canary-local',
  "import { type Shape, thing } from 'canary-absent-package'",
  "import { local } from '@/lib/canary-local'",
  'const count: number = thing.count + local',
  'const shape: Shape<string> | undefined = thing.get<string>()',
  '```',
  '```ts',
  "import { other } from 'canary-absent-package'",
  '```',
  '```ts check=needs-module:typescript',
  "import ts from 'typescript'",
  '```',
  '```ts title="src/store.ts"',
  'export interface Document { readonly title: string }',
  'export const total = 1',
  '```',
  '```ts title="src/store.ts"',
  "export const first: Document = { title: 'a' }",
  'export const extra = total + 1',
  '```',
  '```ts',
  "import { extra, total } from './store'",
  "if (total + extra !== 3) throw new Error('the file lost what it had')",
  '```',
].join('\n')
/** The opening fence line of each canary block, in order. */
const at = (n: number) =>
  `${CANARY_PAGE}:${CANARY.split('\n').reduce<number[]>((acc, l, i) => (/^```ts/.test(l) ? [...acc, i + 1] : acc), [])[n - 1]}`

let results: IBlockResult[] = []
let seconds = 0

beforeAll(async () => {
  const started = performance.now()
  // A variable of the caller's that no block may see, as a token in CI would be.
  process.env.DOCS_CANARY_SECRET = 'not for the blocks'
  try {
    const extraPages = [
      { page: CANARY_PAGE, text: CANARY },
      { page: OTHER_PAGE, text: OTHER },
    ]
    results = (await checkDocs({ extraPages })).results
  } finally {
    delete process.env.DOCS_CANARY_SECRET
  }
  seconds = (performance.now() - started) / 1000
}, 240_000)

const real = () => results.filter((r) => r.block.page !== CANARY_PAGE && r.block.page !== OTHER_PAGE)

describe('docs code blocks', () => {
  it('every block compiles and runs, or its fence says why not', () => {
    expect(failuresOf(real())).toEqual([])
  })

  it('reads every page it should', () => {
    const pages = new Set(real().map((r) => r.block.page))
    expect(pages).toContain('packages/duck-iam/README.md')
    expect(pages).toContain('skills/duck-iam/SKILL.md')
    expect(pages).toContain('docs/duck-iam-docs/content/docs/course/chapter-1.mdx')
    expect([...pages].some((p) => p.includes('/api/'))).toBe(false)
    expect(real().length).toBeGreaterThan(700)
    // A harness that ran nothing would pass everything.
    expect(real().filter((r) => r.run === 'ok').length).toBeGreaterThan(150)
  })

  it('catches each kind of wrong block on its canary page', () => {
    const canary = failuresOf(results.filter((r) => r.block.page === CANARY_PAGE))
    expect(canary).toEqual([
      `${at(1)}: TS2322 at line 2: Type 'string' is not assignable to type 'number'.`,
      `${at(2)}: compiles, but its marker says it shows TS2322`,
      `${at(6)}: throws CANARY: on purpose`,
      `${at(8)}: does not throw CANARY`,
      `${at(9)}: compiles, so it needs no check=excerpt marker`,
      expect.stringMatching(new RegExp(`^${at(11)}: the check= marker is wrong: unknown reason "bogus"`)),
      expect.stringMatching(new RegExp(`^${at(13)}: reaches outside the process when run`)),
      // The `//` inside the string does not hide the fetch after it.
      expect.stringMatching(new RegExp(`^${at(14)}: reaches outside the process when run`)),
      // A chain fragment is type-checked on a builder.
      expect.stringMatching(new RegExp(`^${at(16)}: TS2345 at line ${Number(at(16).split(':')[1]) + 1}: `)),
      // A module only a marker supplies is supplied to the marked block alone, and a marker must be needed.
      `${at(18)}: imports canary-absent-package, which the repo does not have; mark it check=needs-module:canary-absent-package`,
      `${at(19)}: typescript resolves here, so it needs no check=needs-module marker`,
    ])
    const byLine = (n: number) => results.find((r) => `${r.block.page}:${r.block.line}` === at(n))
    // A titled file is what a later block imports, and an earlier block's names reach the next.
    expect(byLine(5)).toMatchObject({ compiled: 'clean', run: 'ok' })
    expect(byLine(7)).toMatchObject({ run: 'threw', thrown: { code: 'CANARY' } })
    expect(byLine(10)?.compiled).toBe('parse')
    // The engine the page never builds is a stand-in: type-checked, never run.
    expect(byLine(12)).toMatchObject({ compiled: 'clean', run: 'skipped' })
    // A resource named in a string is not the DOM, and the block runs without the caller's environment.
    expect(byLine(15)).toMatchObject({ compiled: 'clean', run: 'ok' })
    // The rest of a marked module-user is type-checked; the module is not there to run it.
    expect(byLine(17)).toMatchObject({ compiled: 'clean', run: 'skipped' })
    // A titled block that shows part of a file keeps what the file had, its own `Document` ahead of the DOM's.
    expect(byLine(21)).toMatchObject({ compiled: 'clean' })
    expect(byLine(22)).toMatchObject({ compiled: 'clean', run: 'ok' })
  })

  it('reads a module one page marks absent from the page that has it', () => {
    const other = results.filter((r) => r.block.page === OTHER_PAGE)
    expect(failuresOf(other)).toEqual([])
    expect(other.map((r) => r.run)).toEqual(['ok', 'ok'])
  })

  it('finishes in reasonable time', () => {
    expect(seconds).toBeLessThan(120)
  })
})

describe('reading a page', () => {
  it('reads only code for what reaches outside: no comment, no string text', () => {
    expect(codeOnly("const u = 'http://x.test/a // b'; fetch(u) // call it\n/* fetch( */ ok")).toBe(
      "const u = ''; fetch(u) \n  ok",
    )
    expect(codeOnly('const t = `a ${fetch("//x")} b ${{ k: 1 }.k} c` + "d"')).toBe(
      'const t = `${fetch("")}${{ k: 1 }.k}` + ""',
    )
  })

  it('tells the DOM from a property of the same name', () => {
    expect(OUTSIDE.test(codeOnly("document.getElementById('perms')"))).toBe(true)
    expect(OUTSIDE.test(codeOnly('await prisma.document.findUnique({ where: { id } })'))).toBe(false)
  })

  it('takes a block from its fence, dedented, with its line and file', () => {
    const page = ['# Title', '', '  ```tsx title="src/App.tsx" check=fragment', '  const a = <div />', '  ```'].join(
      '\n',
    )
    expect(extractBlocks('p.mdx', page)).toEqual([
      {
        code: 'const a = <div />',
        ext: 'tsx',
        line: 3,
        marker: { args: [], reason: 'fragment' },
        markerError: undefined,
        page: 'p.mdx',
        path: 'src/App.tsx',
      },
    ])
  })

  it('names a file from a first-line path comment, or a title with a note after it', () => {
    expect(extractBlocks('p.mdx', '```ts\n// lib/engine.ts\nexport {}\n```')[0]?.path).toBe('lib/engine.ts')
    expect(extractBlocks('p.mdx', '```ts title="src/a.ts (as of chapter 4)"\nexport {}\n```')[0]?.path).toBe('src/a.ts')
    expect(extractBlocks('p.mdx', '```ts title="Upstash (REST)"\nexport {}\n```')[0]?.path).toBeUndefined()
  })

  it('reads the marker reasons it knows and refuses the rest', () => {
    expect(parseMarker('title="x.ts"')).toEqual({})
    expect(parseMarker('check=shows-error:TS2345,TS2322')).toEqual({
      marker: { args: ['TS2345', 'TS2322'], reason: 'shows-error' },
    })
    expect(parseMarker('check=needs-service:redis').marker?.reason).toBe('needs-service')
    expect(parseMarker('check=throws:IAM_SCOPE_INVALID').marker?.args).toEqual(['IAM_SCOPE_INVALID'])
    expect(parseMarker('check=excerpt:why').error).toContain('takes no argument')
    expect(parseMarker('check=shows-error').error).toContain('needs an argument')
    expect(parseMarker('check=shows-error:2345').error).toContain('TypeScript error codes')
    expect(parseMarker('check=needs-service:coffee').error).toContain('takes one of')
    expect(parseMarker('check=needs-module:@prisma/client,@/lib/auth').marker?.args).toEqual([
      '@prisma/client',
      '@/lib/auth',
    ])
    expect(parseMarker('check=needs-module:./roles').error).toContain('not a relative path')
    expect(parseMarker('check=skip').error).toContain('unknown reason')
    expect(parseMarker('check=excerpt check=fragment').error).toContain('more than one')
  })
})
