import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

// `.github/workflows/publish.yml` builds both packages and publishes them. A build runs code that the lockfile picks
// (turbo, tsdown, rolldown, TypeScript, the install scripts bun trusts), so it has to run in a job that holds no secret
// and no token that can write to the repo. The publish job then publishes the tarballs the build job packed, once
// `scripts/check-release-pack.mjs` has checked them against this commit.
//
// The files this test reads lie outside the package, where turbo does not look, so `.github/workflows/main.yml` runs it
// on every CI run. After changing one of them, run this file directly.

const PKG = join(import.meta.dirname, '../..')
const REPO = join(PKG, '../..')
const WORKFLOW_FILE = '.github/workflows/publish.yml'
const CI_FILE = '.github/workflows/main.yml'
const CHECK = join(REPO, 'scripts/check-release-pack.mjs')

type Yaml = string | Yaml[] | { [key: string]: Yaml }
type YamlMap = { [key: string]: Yaml }
type Line = { indent: number; text: string; raw: string }

/**
 * Reads the block YAML the workflows are written in: mappings, sequences, plain or quoted scalars, flow sequences of
 * plain scalars such as `[main]`, `|` blocks and comments. The repo declares no YAML parser for this package. This one
 * throws on anything else, so a workflow that outgrows it fails here instead of being misread.
 */
function readYaml(source: string, file: string): Yaml {
  const lines: Line[] = source.split('\n').map((raw) => ({
    indent: raw.length - raw.trimStart().length,
    text: raw.trim(),
    raw,
  }))
  let i = 0
  const skipBlank = (): void => {
    while (i < lines.length && (lines[i]?.text === '' || lines[i]?.text.startsWith('#'))) i++
  }
  const isItem = (l: Line | undefined, indent: number): boolean =>
    l !== undefined && l.indent === indent && (l.text === '-' || l.text.startsWith('- '))

  function scalar(raw: string, n: number): Yaml {
    const double = /^"((?:[^"\\]|\\.)*)"(?:\s+#.*)?$/.exec(raw)
    if (double) return JSON.parse(`"${double[1] ?? ''}"`) as string
    const single = /^'((?:[^']|'')*)'(?:\s+#.*)?$/.exec(raw)
    if (single) return (single[1] ?? '').replaceAll("''", "'")
    if (raw === '{}') return {}
    const flow = /^\[([^[\]{}'"#]*)\](?:\s+#.*)?$/.exec(raw)
    if (flow) {
      const items = (flow[1] ?? '').split(',').map((item) => item.trim())
      if (items.length === 1 && items[0] === '') return []
      // An empty item, as in `[a, , b]`, falls through to the throw below.
      if (!items.includes('')) return items
    }
    if (/^[[{&*!|>%@`'"]/.test(raw)) throw new Error(`${file}:${n}: unsupported YAML: ${raw}`)
    return raw.replace(/\s+#.*$/, '')
  }

  function blockScalar(parentIndent: number): string {
    const body: string[] = []
    // The block runs on while lines are blank or indented past its key.
    for (let l = lines[i]; l !== undefined && (l.text === '' || l.indent > parentIndent); l = lines[i]) {
      body.push(l.raw)
      i++
    }
    while (body.length > 0 && body.at(-1)?.trim() === '') body.pop()
    const cut = Math.min(...body.filter((r) => r.trim() !== '').map((r) => r.length - r.trimStart().length))
    return body.map((r) => r.slice(cut)).join('\n')
  }

  function value(rest: string, indent: number, n: number): Yaml {
    if (/^\|[-+]?(?:\s+#.*)?$/.test(rest)) return blockScalar(indent)
    if (rest !== '' && !rest.startsWith('#')) return scalar(rest, n)
    skipBlank()
    const next = lines[i]
    if (next !== undefined && (next.indent > indent || isItem(next, indent))) return block()
    return ''
  }

  function block(): Yaml {
    skipBlank()
    const first = lines[i]
    if (first === undefined) return ''
    return isItem(first, first.indent) ? sequence(first.indent) : mapping(first.indent)
  }

  function mapping(indent: number): YamlMap {
    const out: YamlMap = {}
    for (skipBlank(); i < lines.length; skipBlank()) {
      const l = lines[i]
      if (l === undefined || l.indent < indent || isItem(l, indent)) break
      const n = i + 1
      if (l.indent > indent) throw new Error(`${file}:${n}: unexpected indentation`)
      const m = /^([\w.-]+):(?:\s+(.*))?$/.exec(l.text)
      const key = m?.[1]
      if (key === undefined) throw new Error(`${file}:${n}: expected "key: value", got ${l.text}`)
      if (Object.hasOwn(out, key)) throw new Error(`${file}:${n}: duplicate key ${key}`)
      i++
      out[key] = value(m?.[2] ?? '', indent, n)
    }
    return out
  }

  function sequence(indent: number): Yaml[] {
    const out: Yaml[] = []
    for (skipBlank(); isItem(lines[i], indent); skipBlank()) {
      const l = lines[i] as Line
      const rest = l.text.slice(1).trimStart()
      if (/^[\w.-]+:(?:\s|$)/.test(rest)) {
        // `- key: value` opens a mapping whose keys line up with the first one, after the dash.
        const column = l.raw.indexOf(rest)
        lines[i] = { indent: column, text: rest, raw: l.raw }
        out.push(mapping(column))
      } else {
        i++
        out.push(value(rest, indent, i))
      }
    }
    return out
  }

  const doc = block()
  skipBlank()
  if (i < lines.length) throw new Error(`${file}:${i + 1}: not read: ${lines[i]?.text}`)
  return doc
}

const isMap = (v: Yaml | undefined): v is YamlMap => typeof v === 'object' && !Array.isArray(v)
const text = (v: Yaml | undefined): string => (typeof v === 'string' ? v : '')
function asMap(v: Yaml | undefined, where: string): YamlMap {
  if (!isMap(v)) throw new Error(`${where} is not a mapping`)
  return v
}

type Step = {
  job: string
  name: string
  uses: string
  run: string
  workingDirectory: string
  with: YamlMap
  env: YamlMap
}
type Job = {
  id: string
  if: string
  permissions: Yaml
  environment: string
  needs: string[]
  steps: Step[]
  source: string
}

/** A workflow's top-level mapping, and its jobs with their steps. */
function readWorkflow(file: string): { workflow: YamlMap; jobs: Job[] } {
  const workflow = asMap(readYaml(readFileSync(join(REPO, file), 'utf8'), file), `${file}: the file`)
  const jobs = Object.entries(asMap(workflow.jobs, `${file}: jobs`)).map(([id, node]): Job => {
    const job = asMap(node, `${file}: jobs.${id}`)
    if (!Array.isArray(job.steps)) throw new Error(`${file}: jobs.${id}.steps is not a list`)
    const environment = isMap(job.environment) ? text(job.environment.name) : text(job.environment)
    return {
      id,
      if: text(job.if),
      // A job without its own block gets the workflow's.
      permissions: job.permissions ?? workflow.permissions ?? '',
      environment,
      needs: Array.isArray(job.needs) ? job.needs.map(text) : text(job.needs) === '' ? [] : [text(job.needs)],
      steps: job.steps.map((node, k) => {
        const step = asMap(node, `${file}: jobs.${id}.steps[${k}]`)
        return {
          job: id,
          name: text(step.name) || `step ${k + 1}`,
          uses: text(step.uses),
          run: text(step.run),
          workingDirectory: text(step['working-directory']),
          with: isMap(step.with) ? step.with : {},
          env: isMap(step.env) ? step.env : {},
        }
      }),
      source: JSON.stringify(job),
    }
  })
  return { workflow, jobs }
}

const { workflow, jobs } = readWorkflow(WORKFLOW_FILE)
const job = (id: string): Job | undefined => jobs.find((j) => j.id === id)

/** What a step hands to a shell or to an action that runs it: `run`, and inputs such as `publish-script`. */
const commands = (s: Step): string[] => [s.run, ...Object.values(s.with).map(text)].filter((c) => c !== '')

/** Why a step runs code that the lockfile, not this repo, picks: a build, a pack, an install script or a cached tool. */
function runsDependencyCode(s: Step): string | undefined {
  for (const c of commands(s)) {
    if (/\bturbo\s+run\s+build\b|\btsdown\b|\b(?:bun|npm)\s+run\s+(?:build|release)\b/.test(c)) return `builds: ${c}`
    if (/\bchangeset\s+pack\b|\bnpm\s+pack\b/.test(c)) return `packs, which runs prepack and prepare: ${c}`
    if (/\bbun\s+install\b/.test(c) && !/--ignore-scripts\b/.test(c)) return `runs install scripts: ${c}`
  }
  if (s.uses.startsWith('actions/cache@')) return 'restores a cache'
  if (s.uses.startsWith('oven-sh/setup-bun@') && text(s.with['no-cache']) !== 'true') return 'takes bun from the cache'
  return undefined
}

/** What a job holds that a build must never see: a token that can write, an environment, or a secret. */
function privileges(j: Job): string[] {
  const out: string[] = []
  const perms = j.permissions
  const writes = isMap(perms) ? Object.values(perms).some((v) => text(v) === 'write') : text(perms).includes('write')
  if (writes) out.push(`permissions ${JSON.stringify(perms)}`)
  if (j.environment !== '') out.push(`environment ${j.environment}`)
  if (j.source.includes('secrets.')) out.push('reads secrets')
  return out
}

/** The pack directory, written as an expression in `with:` and as an env var in `run:`. */
const PACK_DIR = '${{ runner.temp }}/release-pack'
const mentionsPackDir = (c: string): boolean => c.replaceAll('$RUNNER_TEMP', '${{ runner.temp }}').includes(PACK_DIR)

describe('the release build runs in a job with no secret and no write token', () => {
  it('CONTROL: reads every job of the workflow with its steps', () => {
    expect(jobs.length).toBeGreaterThanOrEqual(2)
    for (const j of jobs) expect(j.steps.length, j.id).toBeGreaterThan(2)
    expect(jobs.flatMap((j) => j.steps).filter((s) => s.uses === '' && s.run === '')).toEqual([])
  })

  it('runs no build, pack, install script or cached tool in a job that can write or read a secret', () => {
    const found = jobs
      .filter((j) => privileges(j).length > 0)
      .flatMap((j) => j.steps.map((s) => [s, runsDependencyCode(s)] as const))
      .filter(([, why]) => why !== undefined)
      .map(([s, why]) => `${s.job} / ${s.name}: ${why}`)
    expect(found).toEqual([])
  })

  it('builds and packs in one job that holds only a read token', () => {
    const building = jobs.filter((j) => j.steps.some((s) => /^(?:builds|packs)/.test(runsDependencyCode(s) ?? '')))
    expect(building.map((j) => ({ job: j.id, permissions: j.permissions, privileges: privileges(j) }))).toEqual([
      { job: 'build', permissions: { contents: 'read' }, privileges: [] },
    ])
  })

  it('keeps secrets out of the workflow env, which every job gets', () => {
    const env = isMap(workflow.env) ? workflow.env : {}
    expect(Object.keys(env).filter((k) => text(env[k]).includes('secrets.'))).toEqual([])
  })

  it('leaves no token in the checkout for later steps to read', () => {
    const checkouts = jobs.flatMap((j) => j.steps.filter((s) => s.uses.startsWith('actions/checkout@')))
    expect(checkouts.map((s) => s.job)).toEqual(jobs.map((j) => j.id))
    expect(checkouts.filter((s) => text(s.with['persist-credentials']) !== 'false').map((s) => s.job)).toEqual([])
  })

  it('installs exactly what the lockfile says, in every job', () => {
    const installs = jobs.flatMap((j) => j.steps.filter((s) => /\bbun\s+install\b/.test(s.run)))
    expect(installs.map((s) => s.job)).toEqual(jobs.map((j) => j.id))
    expect(installs.filter((s) => !s.run.includes('--frozen-lockfile')).map((s) => `${s.job}: ${s.run}`)).toEqual([])
  })

  it('signs in to npm through trusted publishing, in the publish job alone, with no npm token anywhere', () => {
    expect(readFileSync(join(REPO, WORKFLOW_FILE), 'utf8')).not.toMatch(/NPM_AUTH_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN/)
    // `write-all` grants id-token too.
    const signsIn = jobs.filter((j) =>
      isMap(j.permissions) ? text(j.permissions['id-token']) === 'write' : text(j.permissions) === 'write-all',
    )
    expect(signsIn.map((j) => ({ job: j.id, environment: j.environment }))).toEqual([
      { job: 'publish', environment: 'npm' },
    ])
    // Trusted publishing needs npm 11.5.1 or later. Node 24 ships npm 11, and a registry-url would write an .npmrc that
    // reads a token.
    const node = job('publish')?.steps.find((s) => s.uses.startsWith('actions/setup-node@'))
    expect(text(node?.with['node-version'])).toBe('24')
    expect(node?.with['registry-url']).toBeUndefined()
    const step = job('publish')?.steps.find((s) => s.uses.startsWith('changesets/action/publish@'))
    const script = text(step?.with.script)
    expect(script).toMatch(/\bpublish --from-pack-dir /)
    expect(mentionsPackDir(script)).toBe(true)
  })

  it('publishes what the build job uploaded, after checking it against this commit', () => {
    const build = job('build')
    const publish = job('publish')
    expect(publish?.needs).toEqual(['build'])
    const steps = publish?.steps ?? []
    const pack = build?.steps.find((s) => /\bchangeset\s+pack\b/.test(s.run))
    const upload = build?.steps.find((s) => s.uses.startsWith('actions/upload-artifact@'))
    const download = steps.findIndex((s) => s.uses.startsWith('actions/download-artifact@'))
    const check = steps.findIndex((s) => s.run.includes('node scripts/check-release-pack.mjs'))
    const release = steps.findIndex((s) => s.uses.startsWith('changesets/action/publish@'))
    expect(mentionsPackDir(pack?.run ?? '')).toBe(true)
    expect(text(upload?.with.path)).toBe(PACK_DIR)
    expect(text(steps[download]?.with.name)).toBe(text(upload?.with.name))
    expect(text(steps[download]?.with.path)).toBe(PACK_DIR)
    expect(mentionsPackDir(steps[check]?.run ?? '')).toBe(true)
    expect([download, check, release].every((at) => at >= 0)).toBe(true)
    expect(download < check && check < release).toBe(true)
  })

  it('still opens the version PR, and tags and releases what it publishes, on the same trigger', () => {
    const versionPr = job('release-pr')?.steps.find((s) => s.uses.startsWith('changesets/action@'))
    expect(text(versionPr?.with['version-script'])).toBe('bun run version-packages')
    expect(text(versionPr?.with['pr-title'])).toBe('chore: version packages')
    expect(text(versionPr?.with['commit-message'])).toBe('chore: version packages')
    // changesets/action pushes the tags and creates the GitHub releases unless an input turns that off.
    const changesets = jobs.flatMap((j) => j.steps.filter((s) => s.uses.startsWith('changesets/action')))
    for (const s of changesets) {
      expect(text(s.with['push-git-tags']), s.name).not.toBe('false')
      expect(text(s.with['create-github-releases']), s.name).not.toBe('false')
    }
    expect(job('build')?.if).toBe(
      "startsWith(github.event.head_commit.message, 'chore: version packages') || github.event_name == 'workflow_dispatch'",
    )
  })

  it('versions with the changesets CLI alone: no formatter, the built-in changelog and no commit module', () => {
    // changesets/action runs the version script with the job's GITHUB_TOKEN in its environment. In its default `auto`
    // mode, changesets then formats the changelogs it wrote with the first formatter it finds in node_modules, which
    // here is a prettier that the lockfile installs for another package.
    const root = JSON.parse(readFileSync(join(REPO, 'package.json'), 'utf8')) as { scripts: Record<string, string> }
    expect(Object.entries(root.scripts).filter(([name]) => /^(?:pre|post)?version-packages$/.test(name))).toEqual([
      ['version-packages', 'changeset version'],
    ])
    const config = JSON.parse(readFileSync(join(REPO, '.changeset/config.json'), 'utf8')) as Record<string, unknown>
    expect({ format: config.format, changelog: config.changelog, commit: config.commit }).toEqual({
      format: false,
      changelog: '@changesets/cli/changelog',
      commit: false,
    })
  })

  it('runs in CI on every pull request and push, outside turbo, which does not see the files it reads', () => {
    // turbo picks the packages to test by the files changed inside them. A pull request that changes only publish.yml
    // or the pack check selects no package, and on main turbo replays a cached pass.
    const ci = readWorkflow(CI_FILE)
    expect(Object.keys(asMap(ci.workflow.on, `${CI_FILE}: on`))).toEqual(
      expect.arrayContaining(['pull_request', 'push']),
    )
    const runs = ci.jobs
      .flatMap((j) => j.steps)
      .filter((s) => /\bvitest\s+run\b.*\bsrc\/__tests__\/release-workflow\.test\.ts\b/.test(s.run))
    expect(runs.map((s) => ({ job: s.job, cwd: s.workingDirectory, turbo: /\bturbo\b/.test(s.run) }))).toEqual([
      { job: 'test', cwd: 'packages/duck-iam', turbo: false },
    ])
  })

  it('pins every action to a full commit hash', () => {
    const uses = jobs.flatMap((j) => j.steps.map((s) => s.uses)).filter((u) => u !== '')
    expect(uses.length).toBeGreaterThan(0)
    expect(uses.filter((u) => !/^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/.test(u))).toEqual([])
  })
})

type Entry = {
  kind: string
  name: string
  version: string
  access: string
  tag: string
  tarball: { path: string; integrity: string }
}

type Package = { name: string; version: string; dir: string; manifest: Buffer }

/** The packages under `packages/` that npm receives, at the versions this commit has, with their package.json bytes. */
const releasable: Package[] = readdirSync(join(REPO, 'packages'), { withFileTypes: true })
  .filter((d) => d.isDirectory())
  .flatMap((d) => {
    let raw: Buffer
    try {
      raw = readFileSync(join(REPO, 'packages', d.name, 'package.json'))
    } catch {
      return []
    }
    const manifest = JSON.parse(raw.toString('utf8')) as { name: string; version: string; private?: boolean }
    if (manifest.private === true) return []
    return [{ name: manifest.name, version: manifest.version, dir: `packages/${d.name}`, manifest: raw }]
  })

/** A real package of the same npm account, and not in this repo. */
const OUTSIDER = '@gentleduck/error'

/** This commit's package.json of `p` with `publishConfig` changed, as a compromised build could pack it. */
function withPublishConfig(p: Package, change: Record<string, unknown>): string {
  const manifest = JSON.parse(p.manifest.toString('utf8')) as { publishConfig?: Record<string, unknown> }
  return `${JSON.stringify({ ...manifest, publishConfig: { ...manifest.publishConfig, ...change } }, null, 2)}\n`
}

/** What a publishConfig can add so that npm sends the token through a proxy that reads it. */
const PROXY = { 'https-proxy': 'http://127.0.0.1:9/', 'strict-ssl': false }

type TarEntry = { path: string; data: Buffer | string; type?: string } | 'zero block'

/**
 * A gzipped tar of `entries`, with POSIX ustar headers like the ones `npm pack` writes. It is built by hand so that a
 * test can put in what `npm pack` never writes.
 */
function tarball(entries: TarEntry[]): Buffer {
  const blocks: Buffer[] = []
  for (const entry of entries) {
    if (entry === 'zero block') {
      blocks.push(Buffer.alloc(512))
      continue
    }
    const data = Buffer.from(entry.data)
    const header = Buffer.alloc(512)
    header.write(entry.path, 0, 'latin1')
    header.write('000644 \0', 100, 'latin1')
    header.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124, 'latin1')
    // 1985-10-26T08:15:00Z, the time npm pack gives every file.
    header.write('03560116604\0', 136, 'latin1')
    header.write(entry.type ?? '0', 156, 'latin1')
    header.write('ustar\u000000', 257, 'latin1')
    header.write(' '.repeat(8), 148, 'latin1')
    const sum = header.reduce((total, byte) => total + byte, 0)
    header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'latin1')
    blocks.push(header, data, Buffer.alloc((512 - (data.length % 512)) % 512))
  }
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]))
}

/** A PAX extended header record, `<length> <key>=<value>\n`, whose length counts its own digits. */
function paxRecord(key: string, value: string): string {
  const body = ` ${key}=${value}\n`
  let length = body.length + 1
  while (`${length}${body}`.length !== length) length++
  return `${length}${body}`
}

describe('check-release-pack lets the npm token publish only what this commit releases', () => {
  let work = ''
  const tarballs = new Map<string, string>()
  let impostor = ''

  /** `npm pack` of a package with `manifest` as its package.json and one more file: a real tarball. */
  function npmPack(dir: string, manifest: Buffer | string): string {
    const src = join(dir, 'src')
    mkdirSync(src, { recursive: true })
    writeFileSync(join(src, 'package.json'), manifest)
    writeFileSync(join(src, 'index.js'), 'export {}\n')
    const args = ['pack', src, '--pack-destination', dir, '--json', '--ignore-scripts']
    const r = spawnSync('npm', args, { cwd: dir, encoding: 'utf8' })
    if (r.status !== 0) throw new Error(`npm pack failed: ${r.stderr}`)
    const [out] = JSON.parse(r.stdout) as { filename: string }[]
    if (out === undefined) throw new Error(`npm pack printed no tarball: ${r.stdout}`)
    return join(dir, out.filename)
  }

  const sha256 = (file: string): string => `sha256-${createHash('sha256').update(readFileSync(file)).digest('base64')}`
  /** The file name `changeset pack` gives a tarball. */
  const fileName = (name: string, version: string): string =>
    `${name.replace(/^@/, '').replace('/', '-')}-${version}.tgz`
  const entry = (name: string, version: string, tarball: string): Entry => ({
    kind: 'publish',
    name,
    version,
    access: 'public',
    tag: 'latest',
    tarball: { path: `packages/${fileName(name, version)}`, integrity: sha256(tarball) },
  })

  /** A pack directory laid out as the publish job downloads it, with `files` mapping plan paths to tarballs. */
  function packDir(entries: Entry[], files: [string, string][]): string {
    const dir = mkdtempSync(join(work, 'pack-'))
    mkdirSync(join(dir, 'packages'))
    for (const [path, from] of files) copyFileSync(from, join(dir, path))
    writeFileSync(join(dir, 'publish-plan.json'), JSON.stringify({ version: 1, plan: [entries] }))
    return dir
  }

  function check(dir: string): { status: number | null; out: string } {
    const r = spawnSync(process.execPath, [CHECK, dir], { encoding: 'utf8' })
    return { status: r.status, out: `${r.stdout}${r.stderr}` }
  }

  /** Checks a pack directory whose plan publishes `p` from `file`, with the integrity `file` has. */
  function checkAs(p: Package, file: string): { status: number | null; out: string } {
    const e = entry(p.name, p.version, file)
    return check(packDir([e], [[e.tarball.path, file]]))
  }

  /** Writes a hand-built tarball where the plan expects one for `p`. */
  function crafted(p: Package, entries: TarEntry[]): string {
    const file = join(mkdtempSync(join(work, 'crafted-')), fileName(p.name, p.version))
    writeFileSync(file, tarball(entries))
    return file
  }

  const first = (): Package & { tarball: string } => {
    const [p] = releasable
    if (p === undefined) throw new Error('no package under packages/ to release')
    return { ...p, tarball: tarballs.get(p.name) ?? '' }
  }

  beforeAll(() => {
    work = mkdtempSync(join(tmpdir(), 'check-release-pack-test-'))
    for (const [k, p] of releasable.entries()) tarballs.set(p.name, npmPack(join(work, `pkg-${k}`), p.manifest))
    impostor = npmPack(join(work, 'impostor'), JSON.stringify({ name: OUTSIDER, version: first().version }))
  }, 120_000)

  afterAll(() => {
    if (work !== '') rmSync(work, { recursive: true, force: true })
  })

  it('accepts what changeset pack writes for the packages of this commit', () => {
    expect(releasable.map((p) => p.name).sort()).toEqual(['@gentleduck/auth', '@gentleduck/iam'])
    const entries = releasable.map((p) => entry(p.name, p.version, tarballs.get(p.name) ?? ''))
    const files = entries.map((e): [string, string] => [e.tarball.path, tarballs.get(e.name) ?? ''])
    const r = check(packDir(entries, files))
    for (const p of releasable) expect(r.out).toContain(`ok ${p.name}@${p.version}`)
    expect(r.status).toBe(0)
  }, 60_000)

  it('accepts an empty plan, which is what it gets when every version is on npm already', () => {
    const r = check(packDir([], []))
    expect(r.out).toContain('nothing to publish')
    expect(r.status).toBe(0)
  })

  it('CONTROL: accepts a hand-built tarball that holds only the package.json of this commit', () => {
    const p = first()
    const r = checkAs(p, crafted(p, [{ path: 'package/package.json', data: p.manifest }]))
    expect(r.out).toContain(`ok ${p.name}@${p.version}`)
    expect(r.status).toBe(0)
  }, 60_000)

  it('refuses a tarball from which npm reads another package than the plan names', () => {
    const p = first()
    const e = entry(p.name, p.version, impostor)
    const r = check(packDir([e], [[e.tarball.path, impostor]]))
    expect(r.out).toContain(`npm reads ${OUTSIDER}@${p.version}`)
    expect(r.status).toBe(1)
  }, 60_000)

  // npm applies the publishConfig of the package.json it reads out of a tarball as its own config, every key but those
  // on its command line, and changesets passes only --json, --access and --tag.
  it.each<[string, Record<string, unknown>]>([
    [
      'sends the token over plain http through a proxy',
      { registry: 'http://registry.npmjs.org/', proxy: PROXY['https-proxy'] },
    ],
    ['sends the token through a proxy that may present any certificate', PROXY],
  ])(
    'refuses a package.json whose publishConfig %s',
    (_, change) => {
      const p = first()
      const r = checkAs(p, npmPack(mkdtempSync(join(work, 'redirect-')), withPublishConfig(p, change)))
      expect(r.out).toContain(`is not ${p.dir}/package.json of this commit`)
      expect(r.status).toBe(1)
    },
    60_000,
  )

  // npm extracts every entry with the first path segment stripped, later ones over earlier ones, and reads the
  // package.json that is left. A reader that looks up package/package.json by name can find another one.
  it.each<[string, (clean: Buffer, redirected: string) => TarEntry[], string]>([
    [
      'a second package.json outside package/, which npm reads in place of the first',
      (clean, redirected) => [
        { path: 'package/package.json', data: clean },
        { path: 'x/package.json', data: redirected },
      ],
      'x/package.json, outside package/',
    ],
    [
      'package/package.json twice, where npm reads the second',
      (clean, redirected) => [
        { path: 'package/package.json', data: clean },
        { path: 'package/package.json', data: redirected },
      ],
      'package/package.json twice',
    ],
    [
      'an entry hidden after a lone zero block, which npm still reads',
      (clean, redirected) => [
        { path: 'package/package.json', data: clean },
        'zero block',
        { path: 'package/package.json', data: redirected },
      ],
      'after the end of the archive',
    ],
    [
      'a PAX header that renames the next file to package/package.json',
      (clean, redirected) => [
        { path: 'package/package.json', data: clean },
        { path: 'PaxHeader/notes.txt', type: 'x', data: paxRecord('path', 'package/package.json') },
        { path: 'package/notes.txt', data: redirected },
      ],
      'not a regular file',
    ],
  ])(
    'refuses a tarball with %s',
    (_, entries, message) => {
      const p = first()
      const r = checkAs(p, crafted(p, entries(p.manifest, withPublishConfig(p, PROXY))))
      expect(r.out).toContain(message)
      expect(r.status).toBe(1)
    },
    60_000,
  )

  it.each<[string, (e: Entry) => Entry, string]>([
    ['a package that is not under packages/', (e) => ({ ...e, name: OUTSIDER }), 'is not a package under packages/'],
    ['a version this commit does not have', (e) => ({ ...e, version: '99.0.0' }), 'this commit has'],
    ['a dist-tag other than latest', (e) => ({ ...e, tag: 'next' }), 'dist-tag "next"'],
    ['access other than public', (e) => ({ ...e, access: 'restricted' }), 'access "restricted"'],
    ['an entry that is not a publish', (e) => ({ ...e, kind: 'tag-only' }), 'expected a publish entry'],
    [
      'a tarball path that changeset pack does not write',
      (e) => ({ ...e, tarball: { ...e.tarball, path: '../../outside.tgz' } }),
      'tarball "../../outside.tgz"',
    ],
    [
      'a tarball that does not match the plan',
      (e) => ({ ...e, tarball: { ...e.tarball, integrity: 'sha256-AAAA' } }),
      'does not match the plan',
    ],
  ])('refuses %s', (_, change, message) => {
    const p = first()
    const good = entry(p.name, p.version, p.tarball)
    const r = check(packDir([change(good)], [[good.tarball.path, p.tarball]]))
    expect(r.out).toContain(message)
    expect(r.status).toBe(1)
  })
})
