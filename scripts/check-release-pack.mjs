#!/usr/bin/env node
// Checks what the release workflow's build job packed, before the publish job hands it to npm.
//
// The build job runs turbo, tsdown and the install scripts bun trusts, so it holds no secret, and what it uploads is
// no more trusted than those tools. The npm token can publish every package its owner can, not only the two in this
// repo. So before the publish step, the publish job runs this check. Every entry of publish-plan.json has to be a
// package under packages/ that is not private, at the version its package.json has in this commit, going to the
// `latest` dist-tag with public access. Its tarball has to be the file `changeset pack` writes for it, match the
// plan's sha256, and be the same name and version when npm itself reads it, since npm publishes what the tarball says.
// The check stops at the first entry that fails, with exit code 1.
//
// Usage: node scripts/check-release-pack.mjs <pack dir>

import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const REPO = resolve(import.meta.dirname, '..')

// Written synchronously: process.exit does not wait for a pending write to a pipe.
const say = (line) => writeSync(1, `${line}\n`)
function fail(message) {
  writeSync(2, `check-release-pack: ${message}\n`)
  process.exit(1)
}

/** name -> version of each package under packages/ that is not private: the only ones the token may publish. */
function releasable() {
  const out = new Map()
  for (const dir of readdirSync(join(REPO, 'packages'), { withFileTypes: true })) {
    const file = join(REPO, 'packages', dir.name, 'package.json')
    if (!dir.isDirectory() || !existsSync(file)) continue
    const manifest = JSON.parse(readFileSync(file, 'utf8'))
    if (manifest.private !== true) out.set(manifest.name, manifest.version)
  }
  return out
}

/** The file name `changeset pack` gives a tarball: `@scope/name` at 1.2.3 is `scope-name-1.2.3.tgz`. */
const tarballName = (name, version) => `${name.replace(/^@/, '').replace('/', '-')}-${version}.tgz`

/** The name and version npm reads out of a tarball, which are what `npm publish <tarball>` sends. */
function readByNpm(tarball) {
  // An empty working directory, so no project or workspace config takes part.
  const cwd = mkdtempSync(join(tmpdir(), 'check-release-pack-'))
  const run = spawnSync('npm', ['pack', tarball, '--dry-run', '--json', '--ignore-scripts'], { cwd, encoding: 'utf8' })
  rmSync(cwd, { recursive: true, force: true })
  if (run.status !== 0) fail(`npm cannot read ${tarball}: ${run.stderr || run.error?.message}`)
  let read
  try {
    read = JSON.parse(run.stdout)
  } catch {
    fail(`npm printed no JSON for ${tarball}: ${run.stdout}`)
  }
  if (!Array.isArray(read) || read.length !== 1) fail(`npm read ${read?.length} packages out of ${tarball}`)
  return `${read[0].name}@${read[0].version}`
}

const [dir] = process.argv.slice(2)
if (!dir) fail('usage: node scripts/check-release-pack.mjs <pack dir>')
const packDir = resolve(dir)

let file
try {
  file = JSON.parse(readFileSync(join(packDir, 'publish-plan.json'), 'utf8'))
} catch (err) {
  fail(`cannot read publish-plan.json: ${err.message}`)
}
if (file?.version !== 1 || !Array.isArray(file.plan) || !file.plan.every(Array.isArray)) {
  fail('publish-plan.json is not a version 1 publish plan')
}

const packages = releasable()
const seen = new Set()
for (const entry of file.plan.flat()) {
  const id = `${entry?.name}@${entry?.version}`
  // The repo tags no private package, so a plan here holds publish entries only.
  if (entry?.kind !== 'publish') fail(`${id}: expected a publish entry, got ${JSON.stringify(entry?.kind)}`)
  if (!packages.has(entry.name)) fail(`${id}: ${entry.name} is not a package under packages/ that this repo publishes`)
  const version = packages.get(entry.name)
  if (entry.version !== version) fail(`${id}: this commit has ${entry.name} at ${version}`)
  if (seen.has(entry.name)) fail(`${id}: listed twice`)
  seen.add(entry.name)
  if (entry.access !== 'public') fail(`${id}: access ${JSON.stringify(entry.access)}, expected "public"`)
  // Pre mode would publish to another dist-tag. This check would need to learn that tag first.
  if (entry.tag !== 'latest') fail(`${id}: dist-tag ${JSON.stringify(entry.tag)}, expected "latest"`)
  const path = `packages/${tarballName(entry.name, entry.version)}`
  if (entry.tarball?.path !== path) fail(`${id}: tarball ${JSON.stringify(entry.tarball?.path)}, expected "${path}"`)
  const tarball = join(packDir, path)
  if (!lstatSync(tarball, { throwIfNoEntry: false })?.isFile()) fail(`${id}: ${path} is not a file`)
  const sha256 = `sha256-${createHash('sha256').update(readFileSync(tarball)).digest('base64')}`
  if (entry.tarball.integrity !== sha256) fail(`${id}: ${path} does not match the plan's integrity`)
  const read = readByNpm(tarball)
  if (read !== id) fail(`${id}: npm reads ${read} out of ${path}`)
  say(`ok ${id} (${path})`)
}
if (seen.size === 0) say('nothing to publish')
