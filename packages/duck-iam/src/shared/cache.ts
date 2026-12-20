import type { IamEngine } from '../core'
import { throwIamError } from '../core/errors'

/** A cached value, linked to the entries used just before and just after it. */
interface ICacheEntry<V> {
  readonly key: string
  readonly value: V
  readonly expiresAt: number
  older: ICacheEntry<V> | undefined
  newer: ICacheEntry<V> | undefined
}

/**
 * LRU cache with TTL expiry. Used by {@link IamEngine} for policies, roles and subjects.
 * PERF: the order of use is a linked list. Deleting a key and adding it again would keep the map itself in that order,
 * but a `Map` leaves a dead slot behind for every delete: with 10,000 entries held, the busiest keys cost 14us a read.
 *
 * @template V - Type of cached values.
 */
export class IamLRUCache<V> {
  private _map = new Map<string, ICacheEntry<V>>()
  private _oldest: ICacheEntry<V> | undefined
  private _newest: ICacheEntry<V> | undefined
  private _maxSize: number
  private _ttl: number
  private _hits = 0
  private _misses = 0

  /**
   * @param maxSize - Max entries before the least recently used one is evicted.
   * @param ttlMs - Time-to-live per entry, in milliseconds.
   * @throws `IAM_CACHE_CONFIG_INVALID` when either is non-finite, `maxSize < 1`, or `ttlMs < 0`.
   */
  constructor(maxSize: number, ttlMs: number) {
    if (!Number.isFinite(maxSize) || maxSize < 1) {
      throwIamError('IAM_CACHE_CONFIG_INVALID', { field: 'maxSize', got: maxSize, constraint: '>= 1' })
    }
    if (!Number.isFinite(ttlMs) || ttlMs < 0) {
      throwIamError('IAM_CACHE_CONFIG_INVALID', { field: 'ttlMs', got: ttlMs, constraint: '>= 0' })
    }
    this._maxSize = maxSize
    this._ttl = ttlMs
  }

  /**
   * Whether `entry` has not yet lapsed as of `now` (defaulting to the current instant).
   * NOTE: `>=`, not `>`: `expiresAt` is exclusive, as it is for grants, so a `notAfter` cap holds to the millisecond.
   * Shared by every reader below, so none can drift from this on when an entry counts as expired.
   */
  private _isLive(entry: { expiresAt: number }, now: number = Date.now()): boolean {
    return now < entry.expiresAt
  }

  /** Puts an entry that is not in the list at its newest end. */
  private _append(entry: ICacheEntry<V>): void {
    entry.older = this._newest
    entry.newer = undefined
    if (this._newest) this._newest.newer = entry
    else this._oldest = entry
    this._newest = entry
  }

  /** Takes an entry out of the list and leaves the map alone. */
  private _unlink(entry: ICacheEntry<V>): void {
    if (entry.older) entry.older.newer = entry.newer
    else this._oldest = entry.newer
    if (entry.newer) entry.newer.older = entry.older
    else this._newest = entry.older
  }

  /** Takes an entry out of both. */
  private _remove(entry: ICacheEntry<V>): void {
    this._map.delete(entry.key)
    this._unlink(entry)
  }

  /** Returns the value and marks it most recently used; `undefined` when missing or expired. */
  get(key: string): V | undefined {
    const entry = this._map.get(key)
    if (!entry || !this._isLive(entry)) {
      if (entry) this._remove(entry)
      this._misses++
      return undefined
    }
    if (entry !== this._newest) {
      this._unlink(entry)
      this._append(entry)
    }
    this._hits++
    return entry.value
  }

  /**
   * The value under `key`, or `undefined` when absent or lapsed. Moves neither LRU order nor stats.
   * NOTE: for internal reads a request did not ask for; `get` would record a hit or miss that skews `cacheHitRate`.
   */
  peek(key: string): V | undefined {
    const entry = this._map.get(key)
    if (!entry) return undefined
    return this._isLive(entry) ? entry.value : undefined
  }

  /**
   * Epoch ms the entry under `key` expires at, or `undefined` when absent or lapsed. Moves neither LRU order nor stats.
   * NOTE: lets a derived cache inherit its source's expiry via {@link IamLRUCache.set}'s `notAfter` instead of a fresh full TTL.
   */
  expiresAt(key: string): number | undefined {
    const entry = this._map.get(key)
    if (!entry) return undefined
    return this._isLive(entry) ? entry.expiresAt : undefined
  }

  /** Hit/miss counters + current size. */
  get stats(): { hits: number; misses: number; size: number } {
    return { hits: this._hits, misses: this._misses, size: this._map.size }
  }

  /** Zeroes the hit and miss counters without clearing stored entries. */
  resetStats(): void {
    this._hits = 0
    this._misses = 0
  }

  /**
   * Stores `value` with a fresh TTL, evicting the least recently used entry at capacity.
   *
   * @param key - Cache key.
   * @param value - Value to store.
   * @param notAfter - Epoch ms the value stops being true; caps the TTL, and a past instant stores nothing.
   */
  set(key: string, value: V, notAfter?: number): void {
    this.delete(key)
    const now = Date.now()
    let expiresAt = now + this._ttl
    if (notAfter !== undefined && Number.isFinite(notAfter) && notAfter < expiresAt) {
      if (notAfter <= now) return
      expiresAt = notAfter
    }
    if (this._oldest && this._map.size >= this._maxSize) this._remove(this._oldest)
    const entry: ICacheEntry<V> = { key, value, expiresAt, older: undefined, newer: undefined }
    this._map.set(key, entry)
    this._append(entry)
  }

  /** Removes one entry; `true` when it existed. */
  delete(key: string): boolean {
    const entry = this._map.get(key)
    if (entry) this._remove(entry)
    return entry !== undefined
  }

  /** Clears entries without resetting stat counters. */
  clear(): void {
    this._map.clear()
    this._oldest = undefined
    this._newest = undefined
  }

  get size(): number {
    return this._map.size
  }

  /** Iterates non-expired entries without refreshing LRU order, all judged against one snapshot instant. */
  *entries(): IterableIterator<[string, V]> {
    const now = Date.now()
    for (const [key, entry] of this._map) {
      if (this._isLive(entry, now)) yield [key, entry.value]
    }
  }
}

/** Factory around {@link IamLRUCache}, for callers who prefer functions to `new`. */
export function iamLRUCache<V>(...args: ConstructorParameters<typeof IamLRUCache<V>>): IamLRUCache<V> {
  return new IamLRUCache<V>(...args)
}
