#!/usr/bin/env node
// Checks what the release workflow's build job packed, before the publish job hands it to npm.
//
// The build job runs turbo, tsdown and the install scripts bun trusts, so it holds no secret, and what it uploads is
// no more trusted than those tools. The npm token can publish every package its owner can, not only the two in this
// repo. npm also takes config from the tarball itself: it applies the publishConfig of the package.json it reads out of
// it, a registry or a proxy included, so a tarball could send the token elsewhere. So before the publish step, the
// publish job runs this check.
//
// Every entry of publish-plan.json has to be a package under packages/ that is not private, at the version its
// package.json has in this commit, going to the `latest` dist-tag with public access. Its tarball has to be the file
// `changeset pack` writes for it and match the plan's sha256. Read as strictly as `npm pack` writes it, the tarball may
// hold only regular files under package/, each once, and its package/package.json has to be byte for byte the one this
// commit has. npm itself then has to read the same files out of it, and the same name and version.
// The check stops at the first entry that fails, with exit code 1.
//
// Usage: node scripts/check-release-pack.mjs <pack dir>

import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { gunzipSync } from 'node:zlib'

const REPO = resolve(import.meta.dirname, '..')

// Written synchronously: process.exit does not wait for a pending write to a pipe.
const say = (line) => writeSync(1, `${line}\n`)
function fail(message) {
  writeSync(2, `check-release-pack: ${message}\n`)
  process.exit(1)
}

/**
 * name -> { version, dir, manifest } of each package under packages/ that is not private: the only ones the token may
 * publish. manifest holds the bytes of its package.json.
 */
function releasable() {
  const out = new Map()
  for (const dir of readdirSync(join(REPO, 'packages'), { withFileTypes: true })) {
    const file = join(REPO, 'packages', dir.name, 'package.json')
    if (!dir.isDirectory() || !existsSync(file)) continue
    const bytes = readFileSync(file)
    const manifest = JSON.parse(bytes.toString('utf8'))
    if (manifest.private !== true) {
      out.set(manifest.name, { version: manifest.version, dir: `packages/${dir.name}`, manifest: bytes })
    }
  }
  return out
}

/** The file name `changeset pack` gives a tarball: `@scope/name` at 1.2.3 is `scope-name-1.2.3.tgz`. */
const tarballName = (name, version) => `${name.replace(/^@/, '').replace('/', '-')}-${version}.tgz`

/**
 * path -> bytes of each file in a .tgz, read only as far as `npm pack` writes one: POSIX ustar headers with a valid
 * checksum and no path prefix, regular files only, every path under package/ once, and nothing but zero blocks after
 * the first zero block. npm reads more than that. It reads on past a lone zero block, takes a path from a PAX header,
 * and strips the first segment of every path, so that a later x/package.json replaces package/package.json. So this
 * refuses whatever it does not take, rather than read it another way than npm does.
 */
function readTarball(file, where) {
  let tar
  try {
    tar = gunzipSync(readFileSync(file))
  } catch (err) {
    fail(`${where} is not gzip: ${err.message}`)
  }
  const files = new Map()
  const seen = new Set()
  let at = 0
  for (;;) {
    if (at + 512 > tar.length) fail(`${where} ends without the zero block that closes a tar archive`)
    const header = tar.subarray(at, at + 512)
    if (header.every((byte) => byte === 0)) break
    const field = (start, length) => {
      const raw = header.subarray(start, start + length)
      const end = raw.indexOf(0)
      return raw.subarray(0, end === -1 ? length : end).toString('latin1')
    }
    let sum = 0
    for (let k = 0; k < 512; k++) sum += k >= 148 && k < 156 ? 0x20 : header[k]
    const checksum = /^ *([0-7]{1,7}) *$/.exec(field(148, 8))
    if (checksum === null || Number.parseInt(checksum[1], 8) !== sum) fail(`${where} has a bad header at byte ${at}`)
    const path = field(0, 100)
    if (header.subarray(257, 265).toString('latin1') !== 'ustar\u000000') {
      fail(`${where} holds ${JSON.stringify(path)} in a header that is not POSIX ustar`)
    }
    const type = String.fromCharCode(header[156])
    if (type !== '0') fail(`${where} holds ${path} of type ${JSON.stringify(type)}, not a regular file`)
    if (header.subarray(345, 500).some((byte) => byte !== 0)) fail(`${where} holds ${path} with a path prefix`)
    if (!/^[\x20-\x7e]+$/.test(path) || path.includes('\\')) {
      fail(`${where} holds a path with bytes this check does not read: ${JSON.stringify(path)}`)
    }
    const segments = path.split('/')
    if (segments.length < 2 || segments[0] !== 'package') fail(`${where} holds ${path}, outside package/`)
    if (segments.some((s) => s === '' || s === '.' || s === '..')) fail(`${where} holds ${path}, not a plain path`)
    // Case too: on a file system that ignores it, package/PACKAGE.JSON lands on package/package.json.
    if (seen.has(path.toLowerCase())) fail(`${where} holds ${path} twice`)
    seen.add(path.toLowerCase())
    const size = /^ *([0-7]{1,11}) *$/.exec(field(124, 12))
    if (size === null) fail(`${where} holds ${path} with a size this check does not read`)
    const start = at + 512
    const end = start + Number.parseInt(size[1], 8)
    if (end > tar.length) fail(`${where} ends inside ${path}`)
    files.set(path, tar.subarray(start, end))
    at = start + Math.ceil((end - start) / 512) * 512
  }
  if (tar.subarray(at).some((byte) => byte !== 0)) fail(`${where} has data after the end of the archive`)
  for (const path of seen) {
    const segments = path.split('/')
    for (let k = 2; k < segments.length; k++) {
      const parent = segments.slice(0, k).join('/')
      if (seen.has(parent)) fail(`${where} holds ${parent} both as a file and as a directory`)
    }
  }
  return files
}

/**
 * The name, version and files npm reads out of a tarball. The name and version are what `npm publish <tarball>` sends,
 * read from the package.json that npm extracts last.
 */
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
  const [{ name, version, files }] = read
  if (!Array.isArray(files)) fail(`npm listed no files for ${tarball}`)
  return { id: `${name}@${version}`, files: files.map((f) => `${f.path} ${f.size}`).sort() }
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
const listed = new Set()
for (const entry of file.plan.flat()) {
  const id = `${entry?.name}@${entry?.version}`
  // The repo tags no private package, so a plan here holds publish entries only.
  if (entry?.kind !== 'publish') fail(`${id}: expected a publish entry, got ${JSON.stringify(entry?.kind)}`)
  const pkg = packages.get(entry.name)
  if (pkg === undefined) fail(`${id}: ${entry.name} is not a package under packages/ that this repo publishes`)
  if (entry.version !== pkg.version) fail(`${id}: this commit has ${entry.name} at ${pkg.version}`)
  if (listed.has(entry.name)) fail(`${id}: listed twice`)
  listed.add(entry.name)
  if (entry.access !== 'public') fail(`${id}: access ${JSON.stringify(entry.access)}, expected "public"`)
  // Pre mode would publish to another dist-tag. This check would need to learn that tag first.
  if (entry.tag !== 'latest') fail(`${id}: dist-tag ${JSON.stringify(entry.tag)}, expected "latest"`)
  const path = `packages/${tarballName(entry.name, entry.version)}`
  if (entry.tarball?.path !== path) fail(`${id}: tarball ${JSON.stringify(entry.tarball?.path)}, expected "${path}"`)
  const tarball = join(packDir, path)
  if (!lstatSync(tarball, { throwIfNoEntry: false })?.isFile()) fail(`${id}: ${path} is not a file`)
  const sha256 = `sha256-${createHash('sha256').update(readFileSync(tarball)).digest('base64')}`
  if (entry.tarball.integrity !== sha256) fail(`${id}: ${path} does not match the plan's integrity`)
  const files = readTarball(tarball, `${id}: ${path}`)
  const read = readByNpm(tarball)
  if (read.id !== id) fail(`${id}: npm reads ${read.id} out of ${path}`)
  const ours = [...files].map(([name, data]) => `${name.slice('package/'.length)} ${data.length}`).sort()
  if (JSON.stringify(read.files) !== JSON.stringify(ours)) fail(`${id}: npm reads other files out of ${path}`)
  // npm applies its publishConfig when it publishes, so it has to be the package.json that was reviewed.
  if (!files.get('package/package.json')?.equals(pkg.manifest)) {
    fail(`${id}: package/package.json in ${path} is not ${pkg.dir}/package.json of this commit`)
  }
  say(`ok ${id} (${path})`)
}
if (listed.size === 0) say('nothing to publish')
