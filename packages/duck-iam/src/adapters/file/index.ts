import * as nodePath from 'node:path'
import { type IamKnownOptions, type IamOptionsProblem, iamReadOptions } from '../../core/config/read-options'
import { throwIamError } from '../../core/errors'
import { toError, toErrorMessage } from '../../core/errors/normalize'
import type { AccessControl, IamAdapter, IamPrimitives, IamRequest } from '../../core/types'
import { parsePolicyRow, parseRoleRow, validatePolicy, validateRole } from '../../core/validate'
import { iamAssertNoAssignOptions } from '../../shared/assign-options'
import {
  iamAddAssignmentIfAbsent,
  iamFilterOutRoleAssignment,
  iamPruneRoleAssignments,
  iamScopedRoleEntries,
  iamUnscopedRoleIds,
} from '../../shared/assignment-entries'
import { iamAssertRoleExists } from '../../shared/assignment-target'
import {
  iamAssertAttributesParam,
  iamCopyAttributes,
  iamNarrowAttributes,
  iamRepairableAttributes,
} from '../../shared/attributes'
import { iamRefuseRevokeOfOtherSpelling } from '../../shared/exact-id'
import { iamRowErrorReporter } from '../../shared/row-error-reporter'
import {
  iamCloneRow,
  iamDuplicateJsonKey,
  iamDuplicateKeyReport,
  iamRoleWithoutInherit,
  iamSavablePolicyCopy,
  iamSavableRoleCopy,
  iamUnreadablePolicy,
  iamUnreadableRole,
} from '../../shared/rows'
import { iamAssertAssignableScope } from '../../shared/scope'
import { iamAsRoleLiteral, iamAsScopeLiteral } from '../../shared/tenant-literals'

/** Every stored row in a record, deep-cloned so edits to the result cannot reach the store. */
function listRows<T>(record: Record<string, T>): T[] {
  return Object.values(record).map(iamCloneRow)
}

/** One stored row by id, deep-cloned, or `null` when absent. */
function getRow<T>(record: Record<string, T>, id: string): T | null {
  const row = record[id]
  return row === undefined ? null : iamCloneRow(row)
}

/** Types for the JSON-file adapter. Type-only namespace - zero bundle cost. */
export namespace IamFile {
  /**
   * The minimal `node:fs/promises`-compatible surface used by {@link IamFileAdapter}.
   * Tests inject an in-memory fake; production passes the real Node module.
   */
  export interface IFS {
    /** Reads a file as UTF-8 text. */
    readFile(path: string, encoding: 'utf8'): Promise<string>
    /**
     * Writes a file as UTF-8 text. With a `mode`, a file it creates gets that mode, less the bits the umask clears.
     * The adapter passes a `mode` only for a file it creates, and only to a driver that has `stat` and `chmod`; it
     * passes plain `'utf8'` otherwise.
     * With `flag: 'wx'` it must create the file and fail with EEXIST when anything is at `path`, a link included, as
     * Node's does. The adapter passes it only to a driver without `rename`, for a store it creates under a `rootDir`.
     */
    writeFile(
      path: string,
      data: string,
      options: 'utf8' | { encoding: 'utf8'; mode?: number; flag?: 'wx' },
    ): Promise<void>
    /**
     * Creates a directory. The adapter passes only `mode: 0o700`, never `recursive`, so it creates the store's own
     * folder and nothing above.
     * NOTE: non-recursive so a typo in `init.path` cannot build a deep tree.
     * SECURITY: up to 6.0.0 the folder was made with no mode, so under umask 0 it was 0777 with no sticky bit, and
     * another local user could replace the store in it. A driver that ignores `mode` makes it as it would.
     */
    mkdir(path: string, options?: { recursive?: boolean; mode?: number }): Promise<unknown>
    /**
     * Optional: resolves symlinks. When present, the `rootDir` check rejects symlinks escaping the root;
     * when absent (typical for test fakes), that symlink check is skipped.
     */
    realpath?(path: string): Promise<string>
    /**
     * Optional: tells a link from a regular entry without following it. With `realpath` and a `rootDir`, the adapter
     * asks it about each part of the path that `realpath` reports missing, and refuses one that is a link.
     * SECURITY: `realpath` answers ENOENT for a link whose target is not there yet, the same as for nothing at all, so
     * without `lstat` such a link inside `rootDir` that points out of it passed the check, and a write followed it.
     */
    lstat?(path: string): Promise<{ isSymbolicLink(): boolean }>
    /**
     * Optional: atomically moves `oldPath` over `newPath`, used to write a temp file and rename it over the store.
     * WARN: without it the adapter writes in place, and a crash mid-write can leave a truncated store.
     *
     * @param oldPath - Absolute path of the temporary file.
     * @param newPath - Absolute path to replace.
     */
    rename?(oldPath: string, newPath: string): Promise<void>
    /**
     * Optional, used with `chmod`: reads a file's mode, and its owner and group when the driver knows them, so a write
     * keeps the store's. Its `ino`, `size` and `mtimeMs` tell the adapter that the file changed since it was read.
     * WARN: without both, the temp file renamed over the store gets the driver's default mode, which the umask sets.
     * Without `gid`, a write clears the store's group bits, since nothing says the temp file is in the store's group.
     * Without `size` and `mtimeMs`, or without `stat`, the adapter cannot see a write made through another adapter or
     * another process: it reads the file once and answers from that, as 6.0.0 did.
     */
    stat?(path: string): Promise<{
      mode: number
      uid?: number
      gid?: number
      ino?: number
      size?: number
      mtimeMs?: number
    }>
    /** Optional, used with `stat`: sets a file's mode. The adapter sets the temp file's before the rename. */
    chmod?(path: string, mode: number): Promise<void>
    /**
     * Optional, used with `stat` and `chmod`: gives a file an owner and a group. The adapter gives the temp file the
     * store's before the rename. Without it, or when the process may not, a store whose group the temp file did not
     * get loses its group bits, rather than become readable by another group.
     */
    chown?(path: string, uid: number, gid: number): Promise<void>
    /**
     * Optional: removes a file. The adapter removes its temp file with it when the store changed while that file was
     * written, and writes again on top of the change. Without it, the adapter looks for a change only before it writes.
     */
    unlink?(path: string): Promise<void>
  }

  /** Describes initialization options for {@link IamFileAdapter}. */
  export interface IInit<TFS extends IFS = IFS> {
    /**
     * **Absolute** path of the JSON store file. Construction rejects a relative path, a `..` segment, or a path
     * escaping {@link rootDir}. The file is created on first write, and its parent directory too when only that one is
     * missing.
     */
    path: string
    /**
     * Optional containment root: {@link IamFile.IInit.path} must resolve inside it, after symlink resolution when `realpath` exists.
     * SECURITY: set it whenever `path` derives from caller input; omitting it logs a one-shot warning.
     */
    rootDir?: string
    /** Filesystem driver: `await import('node:fs/promises')` in Node or Bun, or any {@link IFS} for tests. */
    fs: TFS
    /**
     * Called when a stored row fails to parse or validate. A bad policy or role row then fails every read, a bad
     * assignments or attributes row the reads of that subject.
     * SECURITY: none is skipped - a dropped policy could be the one that denies, and a dropped role or grant is what
     * a deny selects on.
     */
    onPolicyError?: IamAdapter.RowErrorHandler<'file'>
  }

  /**
   * The on-disk JSON state shape held by {@link IamFileAdapter}; exposed for typing the cache, not wire API.
   *
   * @template TAction - Constrains valid action strings.
   * @template TResource - Constrains valid resource strings.
   * @template TRole - Constrains valid role strings.
   * @template TScope - Constrains valid scope strings.
   */
  export interface IState<
    TAction extends string,
    TResource extends string,
    TRole extends string,
    TScope extends string,
  > {
    policies: Record<string, AccessControl.IPolicy<TAction, TResource, TRole>>
    /**
     * Policy ids in the order they were saved, which `listPolicies` keeps. Optional in the type only: the adapter always
     * sets it. Without it, the order of `policies`' keys.
     * SECURITY: under `policyCombine: 'first-applicable'` the first policy that applies decides, and an object lists
     * whole-number keys first, JSON.parse too. So a policy `2024` saved after a deny was listed before it, and its allow
     * won. The file keeps the order as `policyOrder` whenever the keys alone would not.
     */
    policyOrder?: string[]
    roles: Record<string, AccessControl.IRole<TAction, TResource, TRole, TScope>>
    assignments: Record<string, Array<{ role: TRole; scope?: TScope }>>
    attributes: Record<string, IamPrimitives.Attributes>
    /**
     * Ids whose attributes row was corrupt at load, mapped to the raw value; reads throw until a write repairs it.
     * NOTE: the raw value is written back on every flush so the next load still detects it, as redis/http do.
     */
    corruptAttributes?: Map<string, unknown>
    /**
     * Ids whose assignments row held a malformed entry, mapped to the raw row; reads throw until a write replaces it.
     * NOTE: a dropped grant may be the one a deny policy targets, so it fails closed exactly as `corruptAttributes` does.
     */
    corruptAssignments?: Map<string, unknown>
  }
}

/**
 * Process-wide latch for the missing-rootDir warning.
 * SECURITY: the warning omits the path so logs cannot act as a path-existence oracle.
 */
let _ROOTDIR_WARNED_FIRED = false

/** A caught value's `.code` (Node's errno tag), or `undefined` when the value carries none. */
function errorCode(err: unknown): unknown {
  return err !== null && err !== undefined ? Reflect.get(Object(err), 'code') : undefined
}

/**
 * Whether `rel`, a path from `nodePath.relative(root, target)`, leaves the root.
 * NOTE: only a whole `..` segment leaves; `..data` is a name inside the root, which a bare `startsWith('..')` refused.
 */
function leavesRoot(rel: string): boolean {
  return rel === '..' || rel.startsWith(`..${nodePath.sep}`) || nodePath.isAbsolute(rel)
}

/** The permission bits, owner and group of the store file, as far as the driver reports them. */
interface IStoreOwnership {
  readonly mode: number
  readonly uid?: number
  readonly gid?: number
}

/** The parsed store, typed loosely: adapters over one file may differ in their type parameters, never in their data. */
type IAnyState = IamFile.IState<string, string, string, string>

/** What a read or a write starts from: a state, and the stamp of the file it came from. */
interface IBase {
  readonly state: IAnyState
  readonly stamp: string | null
}

/**
 * What every adapter over one file in one realm shares.
 * SECURITY: up to 6.0.0 each adapter kept its own copy of the file. A Next app holds one adapter per bundle, so a revoke
 * through one was honored through the others with no time limit, and a write through another put it back on disk.
 */
interface ISharedStore {
  /** The last state read from the file or written to it; `null` before the first read. */
  state: IAnyState | null
  /** The file's stamp when `state` was read or written: see {@link stampOf}. */
  stamp: string | null
  /** Bumped whenever `state` is replaced. */
  gen: number
  /**
   * Whether the file has been read or written in this realm. Once it has, a file that is not there is refused
   * (`IAM_FILE_READ_FAILED`, code `ENOENT`) rather than read as an empty store.
   * SECURITY: a store replaced by removing it and copying the new one in was gone for a moment, and read in that gap
   * as empty: a policy-list refresh then cached "no policies" beside cached roles, and a suspended user was let in.
   */
  seen: boolean
  /**
   * Every read of the file and every write, one at a time, in the order they came. A read answered from `state`
   * without reading the file does not wait in it.
   * SECURITY: reads and writes that overlapped published out of order. An older read that finished after a newer one,
   * or after a write in this realm, put back a state from before another process's revoke, or from before this one's,
   * and a write that started from it put the grant back on disk. In the queue the file only gets newer from one to the
   * next, so each publishes what it read or wrote.
   */
  queue: Promise<unknown>
}

/**
 * The registry's key on `globalThis`. `Symbol.for`, so every copy of the package in the realm (each Next bundle, the
 * ESM and the CommonJS build) finds the same one.
 * WARN: versioned, since another release may share the realm; change the suffix whenever {@link ISharedStore} changes.
 */
const SHARED_STORES = Symbol.for('@gentleduck/iam/file-store/v2')

/**
 * A shared store as the registry holds it: weakly where the runtime can, so a store no adapter uses any more, such as
 * one tenant's file among many, is collected with its state rather than kept for the life of the process.
 */
interface IStoreRef {
  deref(): ISharedStore | undefined
}

/** The registry: by driver, then by path. */
type IStoreRegistry = WeakMap<object, Map<string, IStoreRef>>

/** The module's own registry, used when `globalThis` cannot take one. */
let _localStores: IStoreRegistry | undefined

/** Drops a path's entry once its store is collected, so the registry does not keep one key per path ever opened. */
const _forgetStore =
  typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry<{ byPath: Map<string, IStoreRef>; path: string }>(({ byPath, path }) => {
        if (byPath.get(path)?.deref() === undefined) byPath.delete(path)
      })
    : undefined

/** `store` as the registry holds it: a `WeakRef`, or the store itself on a runtime without one. */
function refTo(store: ISharedStore): IStoreRef {
  return typeof WeakRef === 'function' ? new WeakRef(store) : { deref: () => store }
}

/** The registry of shared stores in this realm. */
function sharedStores(): IStoreRegistry {
  const found: unknown = Reflect.get(globalThis, SHARED_STORES)
  if (found instanceof WeakMap) return found
  if (_localStores !== undefined) return _localStores
  const made: IStoreRegistry = new WeakMap()
  try {
    Object.defineProperty(globalThis, SHARED_STORES, { configurable: false, enumerable: false, value: made })
  } catch {
    // A frozen global: this copy of the package shares within itself only.
    _localStores = made
  }
  return made
}

/**
 * The object that names a driver: the CommonJS exports behind a module namespace, so an adapter given
 * `await import('node:fs/promises')` and one given `require('node:fs/promises')` share. Any other driver names itself.
 */
function driverIdentity(fs: object): object {
  const inner: unknown = Reflect.get(fs, 'default')
  if (typeof inner !== 'object' || inner === null) return fs
  return Reflect.get(inner, 'readFile') === Reflect.get(fs, 'readFile') ? inner : fs
}

/** The shared store for `path` read through `fs`, made on first use. */
function sharedStoreFor(fs: object, path: string): ISharedStore {
  const registry = sharedStores()
  const driver = driverIdentity(fs)
  let byPath = registry.get(driver)
  if (byPath === undefined) {
    byPath = new Map()
    registry.set(driver, byPath)
  }
  const kept = byPath.get(path)?.deref()
  if (kept !== undefined) return kept
  const store: ISharedStore = { gen: 0, queue: Promise.resolve(), seen: false, stamp: null, state: null }
  byPath.set(path, refTo(store))
  _forgetStore?.register(store, { byPath, path })
  return store
}

/**
 * Makes `store` the one the registry gives for `path` read through `fs`, so every adapter made after with that path
 * shares it.
 */
function aliasStore(fs: object, path: string, store: ISharedStore): void {
  const registry = sharedStores()
  const driver = driverIdentity(fs)
  let byPath = registry.get(driver)
  if (byPath === undefined) {
    byPath = new Map()
    registry.set(driver, byPath)
  }
  if (byPath.get(path)?.deref() === store) return
  byPath.set(path, refTo(store))
  _forgetStore?.register(store, { byPath, path })
}

/** The stamp of a store file that is not there. */
const ABSENT = 'absent'

/**
 * A file's stamp: its inode, size and mtime, which change at every write; `null` when the driver reports neither size
 * nor mtime, so a change cannot be seen.
 * NOTE: every write of this adapter renames a new file into place, so the inode changes each time. A write in place by
 * another program that keeps the size, within the mtime's resolution, is not seen until the next change.
 */
function stampOf(stats: { ino?: number; size?: number; mtimeMs?: number }): string | null {
  if (stats.size === undefined && stats.mtimeMs === undefined) return null
  return `${stats.ino ?? ''}:${stats.size ?? ''}:${stats.mtimeMs ?? ''}`
}

/** What {@link IamFileAdapter._writeState} answers when the store changed since its base was read. */
const STORE_CHANGED: unique symbol = Symbol('store changed')

/** How many times a write starts again on a store that keeps changing under it before it is refused. */
const MAX_WRITE_ATTEMPTS = 5

/**
 * A copy of `state` that a write may change without touching it: new records and maps over the same rows.
 * NOTE: rows and assignment arrays are shared with `state`, so a write replaces them and never edits one in place.
 */
function draftOf(state: IAnyState): IAnyState {
  return {
    assignments: Object.assign(Object.create(null), state.assignments),
    attributes: Object.assign(Object.create(null), state.attributes),
    corruptAssignments: new Map(state.corruptAssignments ?? []),
    corruptAttributes: new Map(state.corruptAttributes ?? []),
    policies: Object.assign(Object.create(null), state.policies),
    policyOrder: [...policyIdsOf(state)],
    roles: Object.assign(Object.create(null), state.roles),
  }
}

/** The ids of `state`'s policies in the order they were saved. */
function policyIdsOf(state: IAnyState): readonly string[] {
  return state.policyOrder ?? Object.keys(state.policies)
}

/**
 * The saved order of `stored`'s ids: those `listed` names, once each and only when stored, then the rest in key order.
 * Without `listed`, as a store written before 6.1.0 has, the key order, which is how such a store was listed.
 */
function savedOrder(stored: Record<string, unknown>, listed: readonly string[] | undefined): string[] {
  const keys = Object.keys(stored)
  if (listed === undefined) return keys
  const seen = new Set<string>()
  const out: string[] = []
  for (const id of [...listed, ...keys]) {
    if (seen.has(id) || !Object.hasOwn(stored, id)) continue
    seen.add(id)
    out.push(id)
  }
  return out
}

/**
 * The issue of a valid policy or role row stored under a key that is not its id.
 * SECURITY: reads go by key and the engine goes by id, keeping one role per id, so a role copied under a new key that
 * kept the old id stood in for the original, and its holders got the copy's permissions.
 */
function idIsNotKey(id: string): string {
  return `its id "${id}" is not the key it is stored under`
}

/**
 * Persists the access store as a single JSON file; single-writer model (no external locking).
 * WARN: keep writes to one process. A write checks the file again just before its rename, but another process's
 * write that lands between that check and the rename is lost, a revoke included, so the grant is back on disk. Readers
 * in other processes are fine; several writer processes belong on a database adapter.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @template TFS - The injected `node:fs/promises`-compatible surface; tests inject an in-memory fake,
 * production passes the real Node module.
 *
 * @example
 * ```ts
 * const adapter = new IamFileAdapter({
 *   fs: await import('node:fs/promises'),
 *   path: path.resolve(__dirname, 'iam-store.json'),
 *   rootDir: __dirname,
 * })
 * const engine = new IamEngine({ adapter })
 * ```
 */
export class IamFileAdapter<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TFS extends IamFile.IFS = IamFile.IFS,
> implements IamAdapter.IAdapter<TAction, TResource, TRole, TScope>
{
  private readonly _path: string
  private readonly _parentDir: string
  private readonly _rootDir: string | null
  /** Cache for {@link IamFileAdapter._canonicalRootDir}. */
  private _canonicalRoot: string | null = null
  private readonly _fs: TFS
  private readonly _reportPolicyError: (err: Error, rowId: string) => void
  /**
   * What this adapter shares with every other over the same file in this realm: the one for the file's own path once
   * {@link IamFileAdapter._resolveShared} has found it, and the one for the path as written before.
   */
  private _shared: ISharedStore
  /** The store for the path as written, made at construction; see {@link IamFileAdapter._wasSeen}. */
  private readonly _asWritten: ISharedStore
  /** Whether the file itself has resolved: until it has, each call looks for its own path again. */
  private _ownFound = false
  /** The {@link ISharedStore.gen} whose state this adapter checked `rootDir` for; another adapter may have read it. */
  private _rootCheckedGen = -1
  /** Whether this adapter has read the file, or used what another read; without a stamp, its first call reads it. */
  private _hasRead = false

  /**
   * Creates the adapter; synchronously validates `init.path` for absoluteness, `..`, and `rootDir` containment.
   * SECURITY: each option is read by name, a getter of a class included, and one the adapter does not know is refused
   * (`IAM_ENGINE_INVALID_CONFIG`, with `nearest`): up to 6.0.0 a misspelt `rootdir` was ignored, and the store had no
   * containment root.
   */
  constructor(options: IamFile.IInit<TFS>) {
    const init = iamReadOptions<IamFile.IInit<TFS>>(options, FILE_OPTIONS, refuseFileOptions)
    // Reject raw `..`; path.resolve would silently collapse it.
    if (init.path.split(/[\\/]+/).includes('..')) {
      throwIamError('IAM_FILE_PATH_INVALID', { reason: 'dotdot-segment', path: init.path })
    }
    const resolved = nodePath.resolve(init.path)
    if (!nodePath.isAbsolute(resolved)) {
      throwIamError('IAM_FILE_PATH_INVALID', { reason: 'not-resolvable-absolute', path: init.path })
    }
    // Refuse pre-resolve relative paths; path.resolve would silently join cwd.
    if (!nodePath.isAbsolute(init.path)) {
      throwIamError('IAM_FILE_PATH_INVALID', { reason: 'not-absolute', path: init.path })
    }

    let rootDir: string | null = null
    if (init.rootDir !== undefined) {
      if (!nodePath.isAbsolute(init.rootDir)) {
        throwIamError('IAM_FILE_PATH_INVALID', { reason: 'rootdir-not-absolute', rootDir: init.rootDir })
      }
      rootDir = nodePath.resolve(init.rootDir)
      if (leavesRoot(nodePath.relative(rootDir, resolved))) {
        throwIamError('IAM_FILE_PATH_INVALID', { reason: 'escapes-rootdir', path: resolved, rootDir })
      }
    } else if (!_ROOTDIR_WARNED_FIRED) {
      // Once-per-process; do not echo the path (request-derived; log-oracle).
      _ROOTDIR_WARNED_FIRED = true
      console.warn(
        '[@gentleduck/iam:file] IamFileAdapter constructed without rootDir. ' +
          'Any caller deriving the path from request data should set rootDir for defence in depth.',
      )
    }

    this._path = resolved
    this._parentDir = nodePath.dirname(resolved)
    this._rootDir = rootDir
    // NOTE: the type requires it, but a caller without types can leave it out. 6.0.0 then failed every check; the
    // shared registry is keyed by the driver, so it is named here instead.
    if (typeof init.fs !== 'object' || init.fs === null) {
      throw new TypeError("IamFileAdapter: `fs` is required: pass `await import('node:fs/promises')` or an IamFile.IFS")
    }
    this._fs = init.fs
    this._reportPolicyError = iamRowErrorReporter('file', init.onPolicyError)
    this._asWritten = sharedStoreFor(init.fs, resolved)
    this._shared = this._asWritten
  }

  /**
   * Makes {@link IamFileAdapter._shared} the store for the file's own path, with every link resolved, and answers it.
   * Before the file is there, the store is its folder's own path with the name joined on, and each call looks again;
   * once the file resolves, the path as written leads to its store for every adapter made after. Every write looks
   * again too, so a link pointed elsewhere moves the adapter at its next write. A driver without `realpath` keeps the
   * path as written. Any failure but ENOENT propagates.
   * SECURITY: an earlier form of the registry, never released, was keyed by the path as written, so two adapters in one
   * process on one file spelled two ways, through a link or in another case on a case-insensitive volume, kept two
   * states and two queues, and one's write could put back a grant the other revoked.
   */
  private async _resolveShared(): Promise<ISharedStore> {
    const realpath = this._fs.realpath
    if (!realpath) {
      this._ownFound = true
      return this._shared
    }
    let own: string | null = null
    let ofFile = false
    for (const [at, name] of [
      [this._path, ''],
      [this._parentDir, nodePath.basename(this._path)],
    ] as const) {
      try {
        own = nodePath.join(await realpath.call(this._fs, at), name)
        ofFile = name === ''
        break
      } catch (err) {
        const code = errorCode(err)
        if (code && code !== 'ENOENT') throw err
      }
    }
    if (own !== null) {
      const next = sharedStoreFor(this._fs, own)
      if (next !== this._shared) {
        // What this adapter read and checked is of another store: it reads afresh, and keeps what it has seen.
        if (this._wasSeen()) next.seen = true
        this._shared = next
        this._hasRead = false
        this._rootCheckedGen = -1
      }
      if (ofFile) aliasStore(this._fs, this._path, next)
    }
    if (ofFile) this._ownFound = true
    return this._shared
  }

  /**
   * Whether this adapter's store file has been read or written in this realm, under its own path or as written.
   * See {@link ISharedStore.seen}.
   */
  private _wasSeen(shared: ISharedStore = this._shared): boolean {
    return shared.seen || this._shared.seen || this._asWritten.seen
  }

  /** Marks the store file read or written, under its own path and as written. */
  private _markSeen(shared: ISharedStore): void {
    shared.seen = true
    this._asWritten.seen = true
  }

  /**
   * The store file's stamp now: {@link ABSENT} when it is not there, `null` when the driver cannot tell.
   * NOTE: taken by every call, never shared with one in flight: a stat that began before a write another process
   * finished, and announced, would miss it.
   */
  private async _stampNow(): Promise<string | null> {
    const stat = this._fs.stat
    if (!stat) return null
    try {
      return stampOf(await stat.call(this._fs, this._path))
    } catch (err) {
      const code = errorCode(err)
      if (code === 'ENOENT') return ABSENT
      throwIamError('IAM_FILE_READ_FAILED', {
        code: typeof code === 'string' ? code : 'unknown',
        detail: toErrorMessage(err),
      })
    }
  }

  /**
   * The state to answer from: the shared one when the file has not changed since it was read, else the file read again
   * in the queue. `rootDir` is checked for this adapter either way.
   */
  private async _base(): Promise<IBase> {
    const shared = this._ownFound ? this._shared : await this._resolveShared()
    const stamp = await this._stampNow()
    const known = shared.state
    // Without a stamp nothing can be seen, so each adapter reads the file once and then trusts the shared state.
    const base =
      known !== null && (stamp === null ? this._hasRead : stamp === shared.stamp)
        ? { stamp, state: known }
        : await this._inQueue(shared, this._fresh(shared, shared.gen))
    await this._checkedFor(shared)
    return base
  }

  /** Runs `op` in the queue of `shared`, after every read and write already in it. */
  private _inQueue<T>(shared: ISharedStore, op: () => Promise<T>): Promise<T> {
    const next = shared.queue.then(op, op)
    // The queue's copy swallows rejections so one failure does not hold up later ones; the caller still gets `next`.
    shared.queue = next.catch(() => undefined)
    return next
  }

  /**
   * For the queue: the state as it is on disk now. The shared one when the file still has its stamp, or, without a
   * stamp, when this adapter has read before or another read or write published since `arrivedGen`; else the file
   * read and published.
   */
  private _fresh(shared: ISharedStore, arrivedGen: number): () => Promise<IBase> {
    return async () => {
      const stamp = await this._stampNow()
      const known = shared.state
      if (known !== null && (stamp === null ? this._hasRead || shared.gen !== arrivedGen : stamp === shared.stamp)) {
        return { stamp, state: known }
      }
      await this._assertWithinRoot()
      const state = await this._readState(shared)
      this._publish(shared, state, stamp)
      return { stamp, state }
    }
  }

  /** Makes `state`, read or written at `stamp`, the one every adapter over the file answers from. */
  private _publish(shared: ISharedStore, state: IAnyState, stamp: string | null): void {
    shared.state = state
    shared.stamp = stamp
    shared.gen++
    // Checked for this adapter, unless it has moved to another store since the call began.
    if (shared === this._shared) this._rootCheckedGen = shared.gen
  }

  /** Checks `rootDir` for this adapter when another read or wrote the state it answers from. */
  private async _checkedFor(shared: ISharedStore): Promise<void> {
    const gen = shared.gen
    if (this._rootCheckedGen !== gen || shared !== this._shared) {
      // Another adapter read it, maybe with no rootDir or another one: this adapter checks its own before it answers.
      await this._assertWithinRoot()
      // SECURITY: the generation from before the check. Taken after it, a state another adapter read through a link
      // out of the root while the check ran counted as checked, and was answered from at the next call.
      if (shared === this._shared) this._rootCheckedGen = gen
    }
    if (shared === this._shared) this._hasRead = true
  }

  /** The state to answer a read from. */
  private async _loadState(): Promise<IamFile.IState<TAction, TResource, TRole, TScope>> {
    return (await this._base()).state as IamFile.IState<TAction, TResource, TRole, TScope>
  }

  /**
   * Runs `apply` on a copy of the state as it is on disk, writes the copy, and only then makes it the state reads see.
   * `apply` answers whether it changed anything; when it did not, nothing is written.
   * SECURITY: up to 6.0.0 a write changed the state first and wrote after, so a read in between answered from a write
   * that could still fail. And it wrote its own copy of the whole file, read maybe long before, so a write from a copy
   * read before another process's revoke put the revoked grant back. Now a write runs in the queue, starts from the
   * file as it is, and starts again when the file changed before its rename, up to {@link MAX_WRITE_ATTEMPTS} times.
   */
  private async _mutate(
    apply: (draft: IamFile.IState<TAction, TResource, TRole, TScope>) => boolean,
  ): Promise<boolean> {
    const shared = await this._resolveShared()
    const fresh = this._fresh(shared, shared.gen)
    const wrote = await this._inQueue(shared, async () => {
      for (let attempt = 1; ; attempt++) {
        const base = await fresh()
        await this._checkedFor(shared)
        const draft = draftOf(base.state) as IamFile.IState<TAction, TResource, TRole, TScope>
        if (!apply(draft)) return false
        const stamp = await this._writeState(draft, base.stamp)
        if (stamp === STORE_CHANGED) {
          if (attempt < MAX_WRITE_ATTEMPTS) continue
          throwIamError('IAM_FILE_STORE_CHANGED', { attempts: attempt, path: this._path })
        }
        this._markSeen(shared)
        this._publish(shared, draft, stamp)
        return true
      }
    })
    // The first write made the file: from now on it is found by its own path.
    if (wrote && !this._ownFound) await this._resolveShared()
    return wrote
  }

  /**
   * Resolves symlinks via `realpath`, when the driver has one, and re-checks containment under `_rootDir`.
   * SECURITY: runs before every write, again after the write makes the store's folder, and on every load from disk; a later
   * symlink swap fails the next write.
   */
  private async _assertWithinRoot(): Promise<void> {
    if (!this._rootDir || !this._fs.realpath) return
    const canonical = await this._canonicalStorePath(this._fs.realpath)
    // Two levels missing: the read path's ENOENT branch handles it, and the write's non-recursive mkdir refuses.
    if (canonical === null) return
    // Compare with the root's own realpath, or a symlinked root (`/var` -> `/private/var`) would contain nothing.
    const canonicalRoot = await this._canonicalRootDir(this._rootDir)
    const rel = nodePath.relative(canonicalRoot, canonical)
    if (leavesRoot(rel)) {
      throwIamError('IAM_FILE_PATH_INVALID', {
        reason: 'symlink-escapes-rootdir',
        path: canonical,
        rootDir: canonicalRoot,
      })
    }
  }

  /**
   * Where the store is or would be, with symlinks resolved: the store's own realpath, else its folder's with the file
   * name joined on, else the folder above's with both joined on. `null` when none of the three is there.
   * SECURITY: a write makes the store's folder when only that one is missing. Up to 6.0.0 a missing folder skipped the
   * check, so a link in `rootDir` that left it took the new folder and the first write outside the root.
   * Any failure but ENOENT propagates: a containment check that cannot run must not pass.
   */
  private async _canonicalStorePath(realpath: (path: string) => Promise<string>): Promise<string | null> {
    const missing: string[] = []
    let at = this._path
    for (let level = 0; level < 3; level++) {
      try {
        const real = await realpath.call(this._fs, at)
        return missing.length === 0 ? real : nodePath.join(real, ...missing)
      } catch (err) {
        const code = errorCode(err)
        if (code && code !== 'ENOENT') throw err
        await this._assertNotDanglingLink(at, err)
        missing.unshift(nodePath.basename(at))
        at = nodePath.dirname(at)
      }
    }
    return null
  }

  /**
   * Refuses `at`, which `realpath` reported missing, when it is a link: one whose target is not there yet.
   * SECURITY: where such a link leads cannot be checked, so a write through it could land outside `rootDir`.
   * NOTE: an entry `lstat` finds that is not a link appeared after `realpath` looked; `realpathErr` is thrown then, so the
   * check runs again on the next call rather than pass on a stale answer.
   */
  private async _assertNotDanglingLink(at: string, realpathErr: unknown): Promise<void> {
    const lstat = this._fs.lstat
    if (!lstat) return
    let isLink: boolean
    try {
      isLink = (await lstat.call(this._fs, at)).isSymbolicLink()
    } catch (err) {
      const code = errorCode(err)
      if (code && code !== 'ENOENT') throw err
      return
    }
    if (isLink) throwIamError('IAM_FILE_PATH_INVALID', { reason: 'dangling-symlink', path: at })
    throw realpathErr
  }

  /**
   * Whether the in-place write must create the store with `flag: 'wx'`: under a checked `rootDir`, when the store does
   * not resolve. Then nothing is there, or a link whose target is not; `'wx'` fails on the link rather than follow it.
   */
  private async _mustCreateExclusively(): Promise<boolean> {
    const realpath = this._fs.realpath
    if (this._rootDir === null || !realpath) return false
    try {
      await realpath.call(this._fs, this._path)
      return false
    } catch (err) {
      const code = errorCode(err)
      if (code && code !== 'ENOENT') throw err
      return true
    }
  }

  /**
   * `root` with symlinks resolved, cached for the adapter's lifetime once `root` itself resolves. A root that is not
   * there yet is the nearest folder above it that is, resolved, with the rest joined on, and is resolved again at the
   * next check.
   * SECURITY: up to 6.0.0 a root not there yet was kept as its own text, so under a linked folder (`/var` to
   * `/private/var` on macOS) the store, resolved through the link, was refused as escaping it until restart. Any
   * failure but ENOENT propagates: a containment check that cannot run must not pass.
   * NOTE: assumes the root never moves once it is there; if it does, containment fails closed and writes are refused
   * until restart.
   */
  private async _canonicalRootDir(root: string): Promise<string> {
    if (this._canonicalRoot !== null) return this._canonicalRoot
    const realpath = this._fs.realpath
    if (!realpath) return root
    const missing: string[] = []
    for (let at = root; ; ) {
      try {
        const real = await realpath.call(this._fs, at)
        if (missing.length > 0) return nodePath.join(real, ...missing)
        this._canonicalRoot = real
        return real
      } catch (err) {
        const code = errorCode(err)
        if (code && code !== 'ENOENT') throw err
        const up = nodePath.dirname(at)
        if (up === at) return root
        missing.unshift(nodePath.basename(at))
        at = up
      }
    }
  }

  /**
   * Reads a top-level field: missing is empty, wrong-typed throws.
   * SECURITY: a corrupt `policies` read as `{}` would erase every deny in the store, and a corrupt `assignments` or
   * `attributes` what those denies look at.
   */
  private _rootField(
    parsed: Record<string, unknown>,
    name: 'policies' | 'roles' | 'assignments' | 'attributes',
  ): Record<string, unknown> {
    const v = parsed[name]
    if (v === undefined || v === null) return {}
    if (isPlainObject(v)) return v
    throwIamError('IAM_FILE_STORE_FIELD_INVALID', { field: name, got: Array.isArray(v) ? 'array' : typeof v })
  }

  /**
   * The top-level `policyOrder`: missing is none, anything but a list of strings throws.
   * SECURITY: under first-applicable the order decides, so an order that cannot be read is not guessed at.
   */
  private _policyOrderField(parsed: Record<string, unknown>): string[] | undefined {
    const v = parsed.policyOrder
    if (v === undefined || v === null) return undefined
    if (Array.isArray(v) && v.every((id) => typeof id === 'string')) return v
    throwIamError('IAM_FILE_STORE_FIELD_INVALID', {
      field: 'policyOrder',
      got: Array.isArray(v) ? 'array of other than strings' : typeof v,
    })
  }

  /**
   * Reads and parses the store file. A missing file is an empty store, unless this realm has read or written it
   * before: see {@link ISharedStore.seen}.
   */
  private async _readState(shared: ISharedStore): Promise<IAnyState> {
    let raw: string
    try {
      raw = await this._fs.readFile(this._path, 'utf8')
    } catch (err) {
      // Only ENOENT for a file this realm never saw is an empty store; anything else must surface.
      const code = errorCode(err)
      if (code !== 'ENOENT') {
        throwIamError('IAM_FILE_READ_FAILED', {
          code: typeof code === 'string' ? code : 'unknown',
          detail: toErrorMessage(err),
        })
      }
      if (this._wasSeen(shared)) {
        throwIamError('IAM_FILE_READ_FAILED', {
          code: 'ENOENT',
          detail: 'the store file was there before and is gone; replace it by a rename, never by removing it first',
        })
      }
      // SECURITY: null-prototype dicts, so ids like `__proto__` cannot read or pollute the prototype chain.
      return {
        assignments: Object.create(null),
        attributes: Object.create(null),
        policies: Object.create(null),
        policyOrder: [],
        roles: Object.create(null),
      }
    }
    this._markSeen(shared)
    let parsedRaw: unknown
    try {
      // One byte-order mark, as a Windows editor saves UTF-8 with, is not part of the JSON; up to 6.0.0 it failed the
      // whole store. The next write leaves it out.
      parsedRaw = JSON.parse(raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw)
    } catch (err) {
      // WARN: throw, never answer an empty store; a later write would erase a recoverable file.
      const detail = toError(err)
      this._reportPolicyError(
        new Error(`store is not JSON (a BOM or UTF-16 can be the cause): ${detail.message}`, { cause: detail }),
        this._path,
      )
      throwIamError('IAM_FILE_STORE_CORRUPT', { path: this._path, reason: 'parse-failed' })
    }
    // SECURITY: up to 6.0.0 the later of two equal keys won with no report, in the top-level maps and in every row.
    const twice = iamDuplicateJsonKey(raw)
    if (twice !== null) {
      this._reportPolicyError(new Error(`store has a ${iamDuplicateKeyReport(twice)}`), this._path)
      throwIamError('IAM_FILE_STORE_CORRUPT', { got: 'duplicate key', path: this._path, reason: 'parse-failed' })
    }

    if (!isPlainObject(parsedRaw)) {
      const got = parsedRaw === null ? 'null' : Array.isArray(parsedRaw) ? 'array' : typeof parsedRaw
      this._reportPolicyError(new Error(`store root: expected object, got ${got}`), this._path)
      throwIamError('IAM_FILE_STORE_CORRUPT', { path: this._path, reason: 'not-object', got })
    }
    const parsed = parsedRaw
    // SECURITY: up to 6.0.0 a key besides these was read as if it were not there, so a ban kept under a misspelt
    // `Assignments` lifted with no report, and the next write dropped the key.
    const unknown = Object.keys(parsed).find((key) => !STORE_FIELDS.has(key))
    if (unknown !== undefined) {
      this._reportPolicyError(
        new Error(`store has a key it does not keep: ${JSON.stringify(unknown.slice(0, 100))}`),
        this._path,
      )
      throwIamError('IAM_FILE_STORE_CORRUPT', { got: 'unknown key', path: this._path, reason: 'parse-failed' })
    }

    // Validate rows: a bad policy or role throws, and so does one whose id is not its key. Null-proto dicts block
    // prototype pollution.
    const policies: Record<string, AccessControl.IPolicy<string, string, string>> = Object.create(null)
    const policiesRaw = this._rootField(parsed, 'policies')
    for (const [rowId, p] of Object.entries(policiesRaw)) {
      const policy = parsePolicyRow<string, string, string>(p)
      if (policy !== null && policy.id === rowId) {
        policies[rowId] = policy
      } else {
        const issues =
          policy === null
            ? validatePolicy(p)
                .issues.map((i) => i.message)
                .join('; ')
            : idIsNotKey(policy.id)
        this._reportPolicyError(new Error(`Invalid policy "${rowId}": ${issues}`), rowId)
        throw iamUnreadablePolicy('file', rowId, issues)
      }
    }
    const roles: Record<string, AccessControl.IRole<string, string, string, string>> = Object.create(null)
    const rolesRaw = this._rootField(parsed, 'roles')
    for (const [rowId, r] of Object.entries(rolesRaw)) {
      const role = parseRoleRow<string, string, string, string>(r)
      if (role !== null && role.id === rowId) {
        roles[rowId] = role
      } else {
        const issues =
          role === null
            ? validateRole(r)
                .issues.map((i) => i.message)
                .join('; ')
            : idIsNotKey(role.id)
        this._reportPolicyError(new Error(`Invalid role "${rowId}": ${issues}`), rowId)
        throw iamUnreadableRole('file', rowId, issues)
      }
    }

    return {
      policies,
      policyOrder: savedOrder(policies, this._policyOrderField(parsed)),
      roles,
      ...parseFileAssignments<string, string>(this._rootField(parsed, 'assignments'), (rowId, reason) =>
        this._reportPolicyError(new Error(`assignments[${rowId}]: ${reason}`), rowId),
      ),
      ...parseFileAttributes(this._rootField(parsed, 'attributes'), (rowId, reason) =>
        this._reportPolicyError(new Error(`attributes[${rowId}]: ${reason}`), rowId),
      ),
    }
  }

  /** The on-disk shape: corrupt rows go back out verbatim, and the `corrupt*` markers never do. */
  private _serializableState(state: IamFile.IState<TAction, TResource, TRole, TScope>): Record<string, unknown> {
    // NOTE: null-prototype, since ids come from the file and `attributes['__proto__'] = raw` would drop that row.
    const attributes: Record<string, unknown> = Object.assign(Object.create(null), state.attributes)
    for (const [id, raw] of state.corruptAttributes ?? []) attributes[id] = raw
    const assignments: Record<string, unknown> = Object.assign(Object.create(null), state.assignments)
    for (const [id, raw] of state.corruptAssignments ?? []) assignments[id] = raw
    // In the order they were saved; the keys alone cannot keep it when an id is a whole number, so then it is written.
    const order = policyIdsOf(state)
    const policies: Record<string, unknown> = Object.create(null)
    for (const id of order) policies[id] = state.policies[id]
    const keysKeepIt = Object.keys(policies).every((id, i) => id === order[i])
    return {
      assignments,
      attributes,
      policies,
      ...(!keysKeepIt && { policyOrder: [...order] }),
      roles: state.roles,
    }
  }

  /**
   * Whether the store is no longer the file `baseStamp` was taken from: another adapter or process wrote it since.
   * Never, when the driver cannot tell.
   */
  private async _changedSince(baseStamp: string | null): Promise<boolean> {
    if (baseStamp === null) return false
    return (await this._stampNow()) !== baseStamp
  }

  /** The stamp of a file this write just made, which the store has once it is renamed into place. */
  private async _stampOfWritten(path: string): Promise<string | null> {
    const stat = this._fs.stat
    return stat ? stampOf(await stat.call(this._fs, path)) : null
  }

  /**
   * Writes `state` to the store, unless the store changed since `baseStamp`: then nothing is written and the answer is
   * {@link STORE_CHANGED}. Otherwise the answer is the new store's stamp.
   */
  private async _writeState(
    state: IamFile.IState<TAction, TResource, TRole, TScope>,
    baseStamp: string | null,
  ): Promise<string | null | typeof STORE_CHANGED> {
    await this._assertWithinRoot()
    // NOTE: non-recursive mkdir of the immediate parent only, so a typo'd `init.path` cannot build a deep tree.
    try {
      await this._fs.mkdir(this._parentDir, { mode: 0o700 })
    } catch (err) {
      // EEXIST is the happy path; anything else surfaces.
      const code = errorCode(err)
      if (code !== 'EEXIST') {
        throwIamError('IAM_FILE_MKDIR_FAILED', {
          path: this._parentDir,
          code: typeof code === 'string' ? code : 'unknown',
        })
      }
    }
    // SECURITY: again now the folder is there, so a folder swapped for a link meanwhile gets nothing written into it.
    await this._assertWithinRoot()
    const data = storeJson(this._serializableState(state), 0, '') ?? '{}'
    const { chmod, stat } = this._fs
    const keepsOwnership = stat !== undefined && chmod !== undefined
    if (await this._changedSince(baseStamp)) return STORE_CHANGED
    if (!this._fs.rename) {
      // WARN: no rename (test fake, browser shim) means an in-place write, which a crash can truncate. A write in place
      // keeps the mode, owner and group of a store that is there; only a new one is given its mode.
      if (await this._mustCreateExclusively()) {
        try {
          await this._fs.writeFile(this._path, data, {
            encoding: 'utf8',
            flag: 'wx',
            ...(keepsOwnership && { mode: 0o600 }),
          })
        } catch (err) {
          // SECURITY: something is there that does not resolve, so a link whose target is not there yet.
          if (errorCode(err) === 'EEXIST') {
            throwIamError('IAM_FILE_PATH_INVALID', { reason: 'dangling-symlink', path: this._path })
          }
          throw err
        }
        if (keepsOwnership) await chmod.call(this._fs, this._path, 0o600)
        return this._stampOfWritten(this._path)
      }
      if (keepsOwnership && (await this._storeOwnership()) === null) {
        await this._fs.writeFile(this._path, data, { encoding: 'utf8', mode: 0o600 })
        await chmod.call(this._fs, this._path, 0o600)
        return this._stampOfWritten(this._path)
      }
      await this._fs.writeFile(this._path, data, 'utf8')
      // WARN: another write between this one and the stat is taken for this one; writing in place cannot tell them apart.
      return this._stampOfWritten(this._path)
    }
    // WARN: temp file then rename, so a crash mid-write leaves the old store, not a truncated one with no denies.
    const target = await this._renameTarget()
    const tmpPath = `${target}.${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}.tmp`
    if (keepsOwnership) {
      // SECURITY: the rename gives the store the temp file's mode, owner and group, and a file created without a mode
      // gets the umask's default, 0644 under umask 022. A new store is created 0600.
      const store = (await this._storeOwnership()) ?? { mode: 0o600 }
      // Created with the owner's bits alone, so no group or other user reads it before its group is right. The umask
      // can clear bits too, so its mode is set again after.
      await this._fs.writeFile(tmpPath, data, { encoding: 'utf8', mode: store.mode & 0o700 })
      await chmod.call(this._fs, tmpPath, await this._takeOwnership(tmpPath, store))
    } else {
      await this._fs.writeFile(tmpPath, data, 'utf8')
    }
    const stamp = await this._stampOfWritten(tmpPath)
    // Once more, as close to the rename as it gets, when the temp file can be taken away again.
    const unlink = this._fs.unlink
    if (unlink && (await this._changedSince(baseStamp))) {
      await unlink.call(this._fs, tmpPath)
      return STORE_CHANGED
    }
    await this._fs.rename(tmpPath, target)
    return stamp
  }

  /**
   * The file the rename lands on: the store with every link resolved, when the driver has `realpath` and the store is
   * there, else the store path. Under a `rootDir`, a target outside it is refused.
   * SECURITY: up to 6.0.0 the rename landed on the path, so a store linked into each release (Capistrano
   * `linked_files`, Deployer `shared_files`) became a regular file at the first write, and the next deploy linked the
   * shared file back, with every grant revoked since. The target is checked here again, since a link swapped after the
   * check before the write would lead elsewhere.
   */
  private async _renameTarget(): Promise<string> {
    const realpath = this._fs.realpath
    if (!realpath) return this._path
    let target: string
    try {
      target = await realpath.call(this._fs, this._path)
    } catch (err) {
      const code = errorCode(err)
      if (code && code !== 'ENOENT') throw err
      return this._path
    }
    if (this._rootDir !== null) {
      const canonicalRoot = await this._canonicalRootDir(this._rootDir)
      if (leavesRoot(nodePath.relative(canonicalRoot, target))) {
        throwIamError('IAM_FILE_PATH_INVALID', {
          path: target,
          reason: 'symlink-escapes-rootdir',
          rootDir: canonicalRoot,
        })
      }
    }
    return target
  }

  /**
   * The store's permission bits, owner and group, or `null` when there is no store yet.
   * NOTE: any failure but ENOENT surfaces, rather than guess at a mode.
   */
  private async _storeOwnership(): Promise<IStoreOwnership | null> {
    const stat = this._fs.stat
    if (!stat) return null
    try {
      const { gid, mode, uid } = await stat.call(this._fs, this._path)
      return { gid, mode: mode & 0o777, uid }
    } catch (err) {
      if (errorCode(err) !== 'ENOENT') throw err
      return null
    }
  }

  /**
   * Gives the temp file the store's owner and group where the process may, and returns the mode the temp file may then
   * have: the store's, or the store's without its group bits when the group could not be kept.
   * SECURITY: the temp file gets the process's group, or the folder's on BSD and under a setgid folder. Renamed over a
   * store at 0640 in a small group, it made the store readable by every member of that other group. The owner can only
   * be kept as root; elsewhere the process owns the new store, and it could already read the old one.
   */
  private async _takeOwnership(tmpPath: string, store: IStoreOwnership): Promise<number> {
    const withoutGroup = store.mode & ~0o070
    const { chown, stat } = this._fs
    // A new store, or a driver whose `stat` reports no group: nothing says the temp file is in the store's group.
    if (store.gid === undefined || !stat) return withoutGroup
    const tmp = await stat.call(this._fs, tmpPath)
    const sameGroup = tmp.gid === store.gid
    const sameOwner = store.uid === undefined || tmp.uid === store.uid
    if (sameGroup && sameOwner) return store.mode
    if (chown) {
      // The store's owner first, which only root may give; then the process's own, with a group the process is in.
      for (const uid of sameOwner ? [tmp.uid] : [store.uid, tmp.uid]) {
        if (uid === undefined) continue
        try {
          await chown.call(this._fs, tmpPath, uid, store.gid)
          return store.mode
        } catch {
          // Not allowed: the next owner, or no group at all.
        }
      }
    }
    return sameGroup ? store.mode : withoutGroup
  }

  /** Lists every policy persisted on disk. */
  async listPolicies(_opts?: IamAdapter.IReadOptions): Promise<AccessControl.IPolicy<TAction, TResource, TRole>[]> {
    const s = await this._loadState()
    return policyIdsOf(s).flatMap((id) => {
      const row = s.policies[id]
      return row === undefined ? [] : [iamCloneRow(row)]
    })
  }

  /** Fetches a policy by ID, or `null` when absent. */
  async getPolicy(
    id: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<AccessControl.IPolicy<TAction, TResource, TRole> | null> {
    const s = await this._loadState()
    return getRow(s.policies, id)
  }

  /** Stores or overwrites a policy and flushes to disk. */
  async savePolicy(p: AccessControl.IPolicy<TAction, TResource, TRole>): Promise<void> {
    const row = iamSavablePolicyCopy('file', p)
    await this._mutate((s) => {
      // A new id goes last; a policy saved again keeps its place.
      if (!Object.hasOwn(s.policies, row.id)) s.policyOrder?.push(row.id)
      s.policies[row.id] = row
      return true
    })
  }

  /** Removes a policy by ID and flushes to disk. */
  async deletePolicy(id: string): Promise<void> {
    await this._mutate((s) => {
      if (Object.hasOwn(s.policies, id)) s.policyOrder = s.policyOrder?.filter((kept) => kept !== id)
      delete s.policies[id]
      return true
    })
  }

  /** Lists every role persisted on disk. */
  async listRoles(_opts?: IamAdapter.IReadOptions): Promise<AccessControl.IRole<TAction, TResource, TRole, TScope>[]> {
    const s = await this._loadState()
    return listRows(s.roles)
  }

  /** Fetches a role by ID, or `null` when absent. */
  async getRole(
    id: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<AccessControl.IRole<TAction, TResource, TRole, TScope> | null> {
    const s = await this._loadState()
    return getRow(s.roles, id)
  }

  /** Stores or overwrites a role and flushes to disk. */
  async saveRole(r: AccessControl.IRole<TAction, TResource, TRole, TScope>): Promise<void> {
    const row = iamSavableRoleCopy('file', r)
    await this._mutate((s) => {
      s.roles[row.id] = row
      return true
    })
  }

  /**
   * Removes a role by ID and every grant that named it, then flushes to disk.
   * NOTE: mirrors the SQL `ON DELETE CASCADE`; a kept orphan would re-grant a role later recreated under that id.
   */
  async deleteRole(id: string): Promise<void> {
    await this._mutate((s) => this._deleteRoleFrom(s, id))
  }

  /** {@link IamFileAdapter.deleteRole} on a draft. */
  private _deleteRoleFrom(s: IamFile.IState<TAction, TResource, TRole, TScope>, id: string): boolean {
    delete s.roles[id]
    for (const [roleId, role] of Object.entries(s.roles)) {
      const stripped = iamRoleWithoutInherit(role, id)
      if (stripped !== null) s.roles[roleId] = stripped
    }
    for (const subjectId of s.corruptAssignments?.keys() ?? []) {
      // The raw row is what gets written back, so the sweep below cannot reach it; say so rather than imply it did.
      this._reportPolicyError(
        new Error(`assignments[${subjectId}]: corrupt, so the grant of role "${id}" was not swept`),
        subjectId,
      )
    }
    for (const [subjectId, entries] of Object.entries(s.assignments)) {
      const kept = iamPruneRoleAssignments(entries, id)
      if (kept === null) continue
      if (kept.length === 0) delete s.assignments[subjectId]
      else s.assignments[subjectId] = kept
    }
    return true
  }

  /** Throws when the subject's assignments row is corrupt; a partial role set is what makes a deny stop applying. */
  private _assertReadableAssignments(s: IamFile.IState<TAction, TResource, TRole, TScope>, id: string): void {
    if (s.corruptAssignments?.has(id)) {
      throwIamError('IAM_FILE_ASSIGNMENTS_CORRUPT', { subjectId: id })
    }
  }

  /** Lists a subject's unscoped (global) role IDs, deduplicated; throws on a corrupt row. */
  async getSubjectRoles(id: string, _opts?: IamAdapter.IReadOptions): Promise<TRole[]> {
    const s = await this._loadState()
    this._assertReadableAssignments(s, id)
    return iamUnscopedRoleIds(s.assignments[id] ?? [])
  }

  /** Lists a subject's scoped `(role, scope)` assignments only; throws on a corrupt row. */
  async getSubjectScopedRoles(
    id: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<IamRequest.IScopedRole<TRole, TScope>[]> {
    const s = await this._loadState()
    this._assertReadableAssignments(s, id)
    return iamScopedRoleEntries(s.assignments[id] ?? [])
  }

  /**
   * Grants a role to a subject, optionally within a scope; duplicate `(role, scope)` pairs are ignored.
   * Refuses a role that is not stored - see {@link iamAssertRoleExists}.
   */
  async assignRole(id: string, roleId: TRole, scope?: TScope, opts?: IamAdapter.IAssignOptions): Promise<void> {
    iamAssertAssignableScope('file', scope)
    iamAssertNoAssignOptions('file', opts)
    await this._mutate((s) => {
      this._assertReadableAssignments(s, id)
      iamAssertRoleExists('file', Object.hasOwn(s.roles, roleId))
      // A copy, since the array is the state reads see until this write is on disk.
      const entries = [...(s.assignments[id] ?? [])]
      iamAddAssignmentIfAbsent(entries, roleId, scope)
      s.assignments[id] = entries
      return true
    })
  }

  /**
   * Removes a role assignment from a subject.
   * WARN: omitting `scope` removes EVERY assignment for the role, scoped ones included (as redis/drizzle/prisma do).
   */
  async revokeRole(id: string, roleId: TRole, scope?: TScope): Promise<void> {
    iamAssertAssignableScope('file', scope, 'lookup')
    await this._mutate((s) => {
      this._assertReadableAssignments(s, id)
      const entries = s.assignments[id]
      // SECURITY: a revoke under another spelling of a grant held removed nothing and said nothing.
      const subjects = Object.entries(s.assignments).filter(([other]) => !s.corruptAssignments?.has(other))
      iamRefuseRevokeOfOtherSpelling(id, entries ?? [], roleId, scope, subjects)
      if (!entries) return false
      s.assignments[id] = iamFilterOutRoleAssignment(entries, roleId, scope)
      return true
    })
  }

  /**
   * Moves an existing assignment to a different scope in place.
   *
   * @returns `false` when no `(roleId, fromScope)` assignment exists for this subject.
   */
  async updateAssignmentScope(id: string, roleId: TRole, fromScope?: TScope, toScope?: TScope): Promise<boolean> {
    iamAssertAssignableScope('file', fromScope, 'lookup')
    iamAssertAssignableScope('file', toScope)
    return this._mutate((s) => {
      this._assertReadableAssignments(s, id)
      const entries = s.assignments[id] ?? []
      const entry = entries.find((e) => e.role === roleId && e.scope === fromScope)
      if (!entry) return false
      // The target scope may already be granted; drop the source rather than duplicate it.
      s.assignments[id] = entries.some((e) => e !== entry && e.role === roleId && e.scope === toScope)
        ? entries.filter((e) => e !== entry)
        : entries.map((e) => (e === entry ? withScope(e, toScope) : e))
      return true
    })
  }

  /** Fetches a subject's attribute bag, or `{}` when none is recorded; throws on a corrupt row. */
  async getSubjectAttributes(id: string, _opts?: IamAdapter.IReadOptions): Promise<IamPrimitives.Attributes> {
    const s = await this._loadState()
    if (s.corruptAttributes?.has(id)) {
      // SECURITY: corrupt is not empty; `{}` would strip ABAC. Matches redis/http.
      throwIamError('IAM_ATTRIBUTES_CORRUPT', { adapter: 'file', subjectId: id, reason: 'not-object' })
    }
    // NOTE: return a copy (see `iamCopyAttributes`); the cached bag is live state the next flush writes to disk.
    const stored = s.attributes[id]
    return stored === undefined ? {} : iamCopyAttributes(stored)
  }

  /**
   * Shallow-merges an attribute patch into the subject's bag and flushes. A corrupt row is repaired only by a patch
   * that names each key that does not read; any other patch onto it throws `IAM_ATTRIBUTES_CORRUPT`.
   */
  async setSubjectAttributes(id: string, attrs: IamPrimitives.Attributes): Promise<void> {
    iamAssertAttributesParam('file', id, attrs)
    // NOTE: copy the patch too; `Object.assign` is shallow, so nested caller arrays would ride out on a later write.
    const patch = iamCopyAttributes(attrs)
    await this._mutate((s) => {
      let base: IamPrimitives.Attributes | undefined = s.attributes[id]
      if (s.corruptAttributes?.has(id)) {
        // SECURITY: up to 6.0.0 any write merged onto `{}` here, so a `suspended` beside a key that did not read was
        // dropped and the subject let in. A write that names each such key repairs the row and keeps the rest; any
        // other is refused, nothing is written, and the row is repaired by hand.
        const kept = iamRepairableAttributes(s.corruptAttributes.get(id), patch)
        if (kept === null) {
          throwIamError('IAM_ATTRIBUTES_CORRUPT', { adapter: 'file', reason: 'not-object', subjectId: id })
        }
        s.corruptAttributes.delete(id)
        base = kept
      }
      s.attributes[id] = Object.assign(Object.create(null), base ?? {}, patch)
      return true
    })
  }
}

/** Structural parser for the `assignments` map; malformed rows are reported and kept in `corruptAssignments`. */
function parseFileAssignments<TRole extends string, TScope extends string>(
  raw: Record<string, unknown>,
  report: (rowId: string, reason: string) => void,
): {
  assignments: Record<string, Array<{ role: TRole; scope?: TScope }>>
  corruptAssignments: Map<string, unknown>
} {
  const corruptAssignments = new Map<string, unknown>()
  const out: Record<string, Array<{ role: TRole; scope?: TScope }>> = Object.create(null)
  for (const [rowId, rowVal] of Object.entries(raw)) {
    if (!Array.isArray(rowVal)) {
      report(rowId, `expected array of {role, scope?}, got ${rowVal === null ? 'null' : typeof rowVal}`)
      corruptAssignments.set(rowId, rowVal)
      continue
    }
    // SECURITY: a dropped grant may be the one a deny policy targets, so a bad entry corrupts the row and
    // reads throw; the readable entries are kept only so an explicit write can repair the row without losing them.
    const entries: Array<{ role: TRole; scope?: TScope }> = []
    for (const [i, entry] of rowVal.entries()) {
      if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
        report(rowId, `assignment entry [${i}] not a plain object`)
        corruptAssignments.set(rowId, rowVal)
        continue
      }
      const role = Reflect.get(entry, 'role')
      if (typeof role !== 'string' || role.length === 0) {
        report(rowId, `assignment entry [${i}] missing/non-string role`)
        corruptAssignments.set(rowId, rowVal)
        continue
      }
      // SECURITY: up to 6.0.0 a key besides these two was dropped, so `{ role, Scope }` or `{ role, expiresAt }` loaded
      // as a permanent global grant, and the next write erased the key.
      const other = Object.keys(entry).find((key) => key !== 'role' && key !== 'scope')
      if (other !== undefined) {
        report(
          rowId,
          `assignment entry [${i}] has a key the store does not keep: ${JSON.stringify(other.slice(0, 100))}`,
        )
        corruptAssignments.set(rowId, rowVal)
        continue
      }
      const scope = Reflect.get(entry, 'scope')
      if (scope !== undefined && (typeof scope !== 'string' || scope.length === 0)) {
        report(rowId, `assignment entry [${i}] scope must be a non-empty string when present`)
        corruptAssignments.set(rowId, rowVal)
        continue
      }
      const narrowed: { role: TRole; scope?: TScope } =
        scope === undefined
          ? { role: iamAsRoleLiteral<TRole>(role) }
          : { role: iamAsRoleLiteral<TRole>(role), scope: iamAsScopeLiteral<TScope>(scope) }
      entries.push(narrowed)
    }
    out[rowId] = entries
  }
  return { assignments: out, corruptAssignments }
}

/** How deep the store file is indented; below it, each value is written on one line. */
const INDENT_DEPTH = 12

/**
 * `value` as JSON, as `JSON.stringify(value, null, 2)` writes it down to {@link INDENT_DEPTH}, and below that each value
 * on one line. `undefined` for a value JSON leaves out, as `JSON.stringify` answers.
 * SECURITY: indented to every depth, each line of a row at the depth limit carried up to 200 spaces, so a wide row
 * nested near it grew the file about a hundred times its own size; up to 6.0.0, with no depth limit on Bun, one row
 * nested 30,000 deep made it 1.8 GB. A store of ordinary depth is written as before, byte for byte.
 */
function storeJson(value: unknown, depth: number, pad: string): string | undefined {
  if (depth >= INDENT_DEPTH || typeof value !== 'object' || value === null) return JSON.stringify(value)
  if (typeof Reflect.get(value, 'toJSON') === 'function') return JSON.stringify(value)
  const inner = `${pad}  `
  if (Array.isArray(value)) {
    if (value.length === 0) return '[]'
    const items = value.map((item: unknown) => storeJson(item, depth + 1, inner) ?? 'null')
    return `[\n${inner}${items.join(`,\n${inner}`)}\n${pad}]`
  }
  const members: string[] = []
  for (const key of Object.keys(value)) {
    const text = storeJson(Reflect.get(value, key), depth + 1, inner)
    if (text !== undefined) members.push(`${JSON.stringify(key)}: ${text}`)
  }
  if (members.length === 0) return '{}'
  return `{\n${inner}${members.join(`,\n${inner}`)}\n${pad}}`
}

/** The top-level keys of a store file: the five {@link IamFileAdapter} writes. */
const STORE_FIELDS: ReadonlySet<string> = new Set(['assignments', 'attributes', 'policies', 'policyOrder', 'roles'])

/** Structural parser for the `attributes` map; malformed rows are reported and kept in `corruptAttributes`. */
function parseFileAttributes(
  raw: Record<string, unknown>,
  report: (rowId: string, reason: string) => void,
): { attributes: Record<string, IamPrimitives.Attributes>; corruptAttributes: Map<string, unknown> } {
  const corruptAttributes = new Map<string, unknown>()
  const out: Record<string, IamPrimitives.Attributes> = Object.create(null)
  for (const [rowId, rowVal] of Object.entries(raw)) {
    if (typeof rowVal !== 'object' || rowVal === null || Array.isArray(rowVal)) {
      report(rowId, `expected attributes object, got ${rowVal === null ? 'null' : typeof rowVal}`)
      corruptAttributes.set(rowId, rowVal)
      continue
    }
    // SECURITY: an unstorable value corrupts the whole row so reads throw; an absent attribute would retire denies.
    const narrowed = iamNarrowAttributes(rowVal)
    if (narrowed === null) {
      report(rowId, 'attribute values must be scalars, arrays of scalars, or flat records of scalars')
      corruptAttributes.set(rowId, rowVal)
      continue
    }
    const attrs: IamPrimitives.Attributes = Object.assign(Object.create(null), narrowed)
    out[rowId] = attrs
  }
  return { attributes: out, corruptAttributes }
}

/** `entry` moved to `scope`, as a new entry: the old one belongs to the state reads see until the write is on disk. */
function withScope<TRole extends string, TScope extends string>(
  entry: { role: TRole; scope?: TScope },
  scope: TScope | undefined,
): { role: TRole; scope?: TScope } {
  return scope === undefined ? { role: entry.role } : { role: entry.role, scope }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/** Every option of {@link IamFile.IInit}, which the constructor reads by name. */
const FILE_OPTIONS: IamKnownOptions<IamFile.IInit> = { fs: true, onPolicyError: true, path: true, rootDir: true }

/** Throws for options `iamReadOptions` refuses: no object, or an option the adapter does not know. */
function refuseFileOptions(problem: IamOptionsProblem): never {
  if (problem.reason === 'not-an-object') {
    return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: 'an object of IamFileAdapter options',
      field: 'init',
      got: problem.got,
    })
  }
  return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
    constraint: 'an option of IamFileAdapter',
    field: problem.key,
    got: 'unknown option',
    ...(problem.nearest !== undefined && { nearest: problem.nearest }),
  })
}

/** Factory around {@link IamFileAdapter}, for callers who prefer functions to `new`. */
export function iamFileAdapter(...args: ConstructorParameters<typeof IamFileAdapter>): IamFileAdapter {
  return new IamFileAdapter(...args)
}
