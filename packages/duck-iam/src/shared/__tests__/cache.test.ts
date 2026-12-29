import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode } from '../../core/errors'
import { IamLRUCache, iamLRUCache } from '../cache'

/** What `IAM_CACHE_CONFIG_INVALID` says about a refused size or TTL, or `undefined` when nothing was refused. */
function refusalOf(build: () => unknown): unknown {
  try {
    build()
    return undefined
  } catch (err) {
    if (!hasIamErrorCode(err, 'IAM_CACHE_CONFIG_INVALID')) throw err
    return err.meta
  }
}

describe('IamLRUCache', () => {
  it('stores and retrieves values', () => {
    const cache = new IamLRUCache<string>(10, 60000)
    cache.set('key1', 'value1')
    expect(cache.get('key1')).toBe('value1')
  })

  it('returns undefined for missing keys', () => {
    const cache = new IamLRUCache<string>(10, 60000)
    expect(cache.get('missing')).toBeUndefined()
  })

  it('tracks size correctly', () => {
    const cache = new IamLRUCache<number>(10, 60000)
    expect(cache.size).toBe(0)
    cache.set('a', 1)
    cache.set('b', 2)
    expect(cache.size).toBe(2)
  })

  it('evicts oldest entry when at max size', () => {
    const cache = new IamLRUCache<string>(2, 60000)
    cache.set('a', '1')
    cache.set('b', '2')
    cache.set('c', '3') // should evict 'a'
    expect(cache.get('a')).toBeUndefined()
    expect(cache.get('b')).toBe('2')
    expect(cache.get('c')).toBe('3')
    expect(cache.size).toBe(2)
  })

  it('get() promotes entry to most recently used', () => {
    const cache = new IamLRUCache<string>(2, 60000)
    cache.set('a', '1')
    cache.set('b', '2')
    cache.get('a') // promote 'a'
    cache.set('c', '3') // should evict 'b' (least recently used)
    expect(cache.get('a')).toBe('1')
    expect(cache.get('b')).toBeUndefined()
    expect(cache.get('c')).toBe('3')
  })

  it('delete() removes an entry', () => {
    const cache = new IamLRUCache<string>(10, 60000)
    cache.set('a', '1')
    expect(cache.delete('a')).toBe(true)
    expect(cache.get('a')).toBeUndefined()
    expect(cache.size).toBe(0)
  })

  it('delete() returns false for missing key', () => {
    const cache = new IamLRUCache<string>(10, 60000)
    expect(cache.delete('missing')).toBe(false)
  })

  it('clear() removes all entries', () => {
    const cache = new IamLRUCache<string>(10, 60000)
    cache.set('a', '1')
    cache.set('b', '2')
    cache.clear()
    expect(cache.size).toBe(0)
    expect(cache.get('a')).toBeUndefined()
  })

  it('overwrites existing key without increasing size', () => {
    const cache = new IamLRUCache<string>(10, 60000)
    cache.set('a', '1')
    cache.set('a', '2')
    expect(cache.size).toBe(1)
    expect(cache.get('a')).toBe('2')
  })

  it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY])('rejects a maxSize of %s, and says what is allowed', (got) => {
    const refusal = { constraint: '>= 1', field: 'maxSize', got }
    expect(refusalOf(() => new IamLRUCache<string>(got, 1000))).toEqual(refusal)
  })

  it.each([-1, Number.NaN, Number.POSITIVE_INFINITY])('rejects a ttlMs of %s, and says what is allowed', (got) => {
    expect(refusalOf(() => new IamLRUCache<string>(10, got))).toEqual({ constraint: '>= 0', field: 'ttlMs', got })
  })

  it('holds a single entry at maxSize 1', () => {
    const cache = new IamLRUCache<string>(1, 60000)
    cache.set('a', '1')
    cache.set('b', '2')
    expect(cache.size).toBe(1)
    expect(cache.get('a')).toBeUndefined()
    expect(cache.get('b')).toBe('2')
  })

  it('allows ttlMs of 0 without throwing', () => {
    expect(() => new IamLRUCache<string>(10, 0)).not.toThrow()
  })

  it('evicts in correct LRU order with more than 2 entries', () => {
    const cache = new IamLRUCache<string>(3, 60000)
    cache.set('a', '1')
    cache.set('b', '2')
    cache.set('c', '3')
    cache.get('a') // promote 'a'
    cache.set('d', '4') // should evict 'b' (least recently used)
    expect(cache.get('b')).toBeUndefined()
    expect(cache.get('a')).toBe('1')
    expect(cache.get('c')).toBe('3')
    expect(cache.get('d')).toBe('4')
  })

  // More keys than places, so a wrong order shows within a few steps as the wrong entry evicted.
  it('holds what a plain list would over any mix of operations', () => {
    const KEYS = ['a', 'b', 'c', 'd', 'e']
    let seed = 1
    const next = (below: number): number => {
      seed = (seed * 48271) % 2147483647
      return seed % below
    }
    for (const maxSize of [1, 2, 3, 4]) {
      const cache = new IamLRUCache<number>(maxSize, 60000)
      // Least recently used first.
      let list: [string, number][] = []
      for (let step = 0; step < 5000; step++) {
        const key = KEYS[next(KEYS.length)]!
        const held = list.find(([k]) => k === key)
        const without = list.filter(([k]) => k !== key)
        const op = next(20)
        if (op === 0) {
          cache.clear()
          list = []
        } else if (op <= 2) {
          expect(cache.delete(key)).toBe(held !== undefined)
          list = without
        } else if (op === 3) {
          // Already past its end: stored as nothing, and what was there goes.
          cache.set(key, step, 1)
          list = without
        } else if (op <= 8) {
          cache.set(key, step)
          list = [...without.slice(Math.max(0, without.length - maxSize + 1)), [key, step]]
        } else {
          expect(cache.get(key)).toBe(held?.[1])
          if (held) list = [...without, held]
        }
        expect(new Map(cache.entries())).toEqual(new Map(list))
      }
    }
  })

  // A `Map` keeps a dead slot for every key deleted, so a cache that orders its map has to walk past thousands of them.
  it.each<[string, (cache: IamLRUCache<number>, i: number) => void]>([
    ['reading two keys in turn', (cache, i) => cache.get(`key-${i % 2}`)],
    ['storing a new key when full', (cache, i) => cache.set(`new-${i}`, i)],
  ])('%s costs about the same however many entries are held', (_name, use) => {
    const timeWith = (held: number): number => {
      const times = Array.from({ length: 5 }, () => {
        const cache = new IamLRUCache<number>(held, 60000)
        for (let i = 0; i < held; i++) cache.set(`key-${i}`, i)
        const started = performance.now()
        for (let i = 0; i < 20000; i++) use(cache, i)
        return performance.now() - started
      })
      return Math.min(...times)
    }
    timeWith(10) // warm up
    expect(timeWith(50000)).toBeLessThan(timeWith(10) * 20)
  })

  describe('TTL expiration', () => {
    beforeEach(() => {
      vi.useFakeTimers()
    })

    afterEach(() => {
      vi.useRealTimers()
    })

    it('returns undefined for expired entries', () => {
      const cache = new IamLRUCache<string>(10, 100) // 100ms TTL
      cache.set('a', '1')
      expect(cache.get('a')).toBe('1')

      vi.advanceTimersByTime(150)
      expect(cache.get('a')).toBeUndefined()
    })

    it('removes expired entries on get', () => {
      const cache = new IamLRUCache<string>(10, 100)
      cache.set('a', '1')
      vi.advanceTimersByTime(150)
      expect(cache.get('a')).toBeUndefined()
      expect(cache.size).toBe(0)
    })

    // A grant that runs out has to leave the cache with it, and one that lasts longer must not keep its entry longer.
    it.each([
      ['sooner than the TTL', 40, 40],
      ['with the TTL', 100, 100],
      ['later than the TTL', 500, 100],
    ])('a `notAfter` %s ends the entry at whichever comes first', (_label, notAfterIn, endsIn) => {
      const cache = new IamLRUCache<string>(10, 100)
      const now = Date.now()
      cache.set('a', '1', now + notAfterIn)
      expect(cache.expiresAt('a')).toBe(now + endsIn)
      vi.advanceTimersByTime(endsIn - 1)
      expect(cache.get('a')).toBe('1')
      vi.advanceTimersByTime(1)
      expect(cache.get('a')).toBeUndefined()
    })

    it('a `notAfter` that is now or already past stores nothing, and drops what was there', () => {
      for (const late of [0, 1]) {
        const cache = new IamLRUCache<string>(10, 100)
        cache.set('a', '1')
        cache.set('a', '2', Date.now() - late)
        expect(cache.size).toBe(0)
      }
    })

    // A wall clock set back, by NTP or a VM's time sync, must not stretch what the TTL promises.
    it('ends an entry with its TTL when the wall clock is set back', () => {
      const cache = new IamLRUCache<string>(10, 100)
      cache.set('a', '1')
      vi.setSystemTime(Date.now() - 5 * 60_000)
      vi.advanceTimersByTime(99)
      expect(cache.get('a')).toBe('1')
      vi.advanceTimersByTime(1)
      expect(cache.get('a')).toBeUndefined()
    })

    it('ends an entry at its `notAfter` when the wall clock is set back', () => {
      const cache = new IamLRUCache<string>(10, 100)
      cache.set('a', '1', Date.now() + 40)
      vi.setSystemTime(Date.now() - 5 * 60_000)
      vi.advanceTimersByTime(40)
      expect([cache.get('a'), [...cache.entries()]]).toEqual([undefined, []])
    })

    // A boundary that names no moment cannot say the value still holds, so the value is not kept for the TTL either.
    // Only `Infinity` says it never ends.
    it.each([
      ['NaN', Number.NaN],
      ['-Infinity', Number.NEGATIVE_INFINITY],
    ])('a `notAfter` of %s stores nothing, and drops what was there', (_label, notAfter) => {
      const cache = new IamLRUCache<string>(10, 100)
      cache.set('a', '1')
      cache.set('a', '2', notAfter)
      expect([cache.get('a'), cache.size]).toEqual([undefined, 0])
    })

    it('a `notAfter` of Infinity keeps the entry for its TTL', () => {
      const cache = new IamLRUCache<string>(10, 100)
      cache.set('a', '1', Number.POSITIVE_INFINITY)
      vi.advanceTimersByTime(99)
      expect(cache.get('a')).toBe('1')
      vi.advanceTimersByTime(1)
      expect(cache.get('a')).toBeUndefined()
    })

    it('a `lapsesBy` of NaN stores nothing', () => {
      const cache = new IamLRUCache<string>(10, 100)
      cache.setLoaded('a', '1', undefined, Number.NaN)
      expect(cache.size).toBe(0)
    })
  })

  // A host that sleeps, a laptop's lid or a paused VM, stops the steady clock on some platforms (Bun on macOS, Node on
  // Linux) while the wall clock goes on. A load begun before the sleep and answered after it was timed on the steady
  // clock alone, so it was cached a full TTL from the wake, and a revoke a peer made during the sleep was honored past
  // the TTL. Each clock can only shorten an entry: a wall clock set back still lengthens nothing.
  describe('a value loaded across a sleep of the host', () => {
    const TTL = 1_000
    let wall: number
    let steady: number
    beforeEach(() => {
      wall = 1_800_000_000_000
      steady = 5_000
      vi.spyOn(Date, 'now').mockImplementation(() => wall)
      vi.spyOn(performance, 'now').mockImplementation(() => steady)
    })
    afterEach(() => {
      vi.restoreAllMocks()
    })

    /** The moment a load began, as the engine records it, on both clocks. */
    const began = () => ({ steady, wall })

    it('is not kept once the wall clock says it began a TTL ago', () => {
      const cache = new IamLRUCache<string>(10, TTL)
      const started = began()
      wall += TTL + 1
      cache.setLoaded('a', '1', undefined, undefined, started)
      expect([cache.get('a'), cache.size]).toEqual([undefined, 0])
    })

    it('is kept until a TTL after it began on the wall clock, though the steady clock stood still', () => {
      const cache = new IamLRUCache<string>(10, TTL)
      const started = began()
      wall += 600
      cache.setLoaded('a', '1', undefined, undefined, started)
      expect(cache.expiresAt('a')).toBe(started.wall + TTL)
      wall += 399
      expect(cache.get('a')).toBe('1')
      wall += 1
      expect(cache.get('a')).toBeUndefined()
    })

    it('a wall clock set back during the load lengthens nothing', () => {
      const cache = new IamLRUCache<string>(10, TTL)
      const started = began()
      wall -= 60_000
      steady += 200
      cache.setLoaded('a', '1', undefined, undefined, started)
      steady += 799
      expect(cache.get('a')).toBe('1')
      steady += 1
      expect(cache.get('a')).toBeUndefined()
    })

    // The wall clock cut the entry short, so the steady clock must hold it to the same end: a wall clock set back once
    // the entry is stored, as a time sync does after a wake, would otherwise keep it until the steady clock's full TTL.
    it.each([
      ['no notAfter', undefined],
      ['a notAfter at the end the wall clock sets', 0],
      ['a notAfter past the end the wall clock sets', 300],
    ])('a wall clock set back after a sleep lengthens nothing, with %s', (_label, pastWallEnd) => {
      const cache = new IamLRUCache<string>(10, TTL)
      const started = began()
      wall += 600
      const notAfter = pastWallEnd === undefined ? undefined : started.wall + TTL + pastWallEnd
      cache.setLoaded('a', '1', notAfter, undefined, started)
      wall -= 60_000
      wall += 399
      steady += 399
      expect(cache.get('a')).toBe('1')
      wall += 1
      steady += 1
      expect([cache.get('a'), cache.size]).toEqual([undefined, 0])
    })

    it('CONTROL: a notAfter before the end the wall clock sets still ends the entry first', () => {
      const cache = new IamLRUCache<string>(10, TTL)
      const started = began()
      wall += 600
      cache.setLoaded('a', '1', started.wall + 800, undefined, started)
      wall -= 60_000
      wall += 199
      steady += 199
      expect(cache.get('a')).toBe('1')
      wall += 1
      steady += 1
      expect(cache.get('a')).toBeUndefined()
    })
  })

  describe('peek() and expiresAt()', () => {
    beforeEach(() => {
      vi.useFakeTimers()
      vi.setSystemTime(1_000)
    })
    afterEach(() => {
      vi.useRealTimers()
    })

    it('answer for a live entry, and nothing for a missing or a lapsed one', () => {
      const cache = new IamLRUCache<string>(2, 100)
      cache.set('a', '1')
      expect(cache.peek('a')).toBe('1')
      expect(cache.expiresAt('a')).toBe(1_100)
      expect(cache.peek('b')).toBeUndefined()
      expect(cache.expiresAt('b')).toBeUndefined()

      vi.setSystemTime(1_100)
      expect(cache.peek('a')).toBeUndefined()
      expect(cache.expiresAt('a')).toBeUndefined()
    })

    it('are not reads: stats and LRU order stay as they were', () => {
      const cache = new IamLRUCache<string>(2, 100)
      cache.set('a', '1')
      cache.set('b', '2')
      cache.peek('a')
      cache.expiresAt('a')
      cache.set('c', '3') // should evict 'a'
      expect([...cache.entries()]).toEqual([
        ['b', '2'],
        ['c', '3'],
      ])
      expect(cache.stats).toMatchObject({ hits: 0, misses: 0 })
    })
  })

  describe('stats', () => {
    it('counts hits and misses', () => {
      const cache = new IamLRUCache<string>(10, 60000)
      cache.set('a', '1')
      cache.get('a') // hit
      cache.get('a') // hit
      cache.get('missing') // miss
      expect(cache.stats).toEqual({ hits: 2, misses: 1, size: 1 })
    })

    it('counts expired reads as misses', () => {
      vi.useFakeTimers()
      try {
        const cache = new IamLRUCache<string>(10, 100)
        cache.set('a', '1')
        vi.advanceTimersByTime(150)
        cache.get('a') // expired -> miss
        expect(cache.stats.misses).toBe(1)
        expect(cache.stats.hits).toBe(0)
      } finally {
        vi.useRealTimers()
      }
    })

    it('resetStats zeroes counters', () => {
      const cache = new IamLRUCache<string>(10, 60000)
      cache.set('a', '1')
      cache.get('a')
      cache.get('missing')
      cache.resetStats()
      expect(cache.stats).toEqual({ hits: 0, misses: 0, size: 1 })
    })
  })

  describe('entries()', () => {
    it('yields nothing for an empty cache', () => {
      const cache = new IamLRUCache<string>(10, 60000)
      expect([...cache.entries()]).toEqual([])
    })

    it('yields live entries in insertion order', () => {
      const cache = new IamLRUCache<string>(10, 60000)
      cache.set('a', '1')
      cache.set('b', '2')
      expect([...cache.entries()]).toEqual([
        ['a', '1'],
        ['b', '2'],
      ])
    })

    it('yields each entry once, whatever the loop reads or deletes', () => {
      const cache = new IamLRUCache<string>(10, 60000)
      for (const key of ['a', 'b', 'c', 'd']) cache.set(key, key)
      const seen: string[] = []
      for (const [key] of cache.entries()) {
        seen.push(key)
        if (key === 'a') cache.get(key)
        if (key === 'b') cache.delete(key)
      }
      expect(seen).toEqual(['a', 'b', 'c', 'd'])
    })

    it('does not count as a read: stats and LRU order are untouched', () => {
      const cache = new IamLRUCache<string>(2, 60000)
      cache.set('a', '1')
      cache.set('b', '2')
      expect([...cache.entries()]).toHaveLength(2)
      expect(cache.stats).toEqual({ hits: 0, misses: 0, size: 2 })
      cache.set('c', '3')
      expect(cache.get('a')).toBeUndefined()
    })

    it('skips expired entries', () => {
      vi.useFakeTimers()
      try {
        const cache = new IamLRUCache<string>(10, 100)
        cache.set('a', '1')
        vi.advanceTimersByTime(150)
        cache.set('b', '2')
        expect([...cache.entries()]).toEqual([['b', '2']])
      } finally {
        vi.useRealTimers()
      }
    })

    // `expiresAt` is exclusive, so the iterator must not yield an entry `get` already refuses.
    it('agrees with get() at the exact expiry millisecond', () => {
      vi.useFakeTimers()
      try {
        const cache = new IamLRUCache<string>(10, 100)
        cache.set('a', '1')
        vi.advanceTimersByTime(100)
        expect(cache.get('a')).toBeUndefined()
        cache.set('a', '1')
        vi.advanceTimersByTime(100)
        expect([...cache.entries()]).toEqual([])
      } finally {
        vi.useRealTimers()
      }
    })
  })
})

describe('iamLRUCache()', () => {
  it('builds an IamLRUCache with the same constructor arguments', () => {
    const cache = iamLRUCache<string>(2, 60000)
    expect(cache).toBeInstanceOf(IamLRUCache)
    cache.set('a', '1')
    cache.set('b', '2')
    cache.set('c', '3')
    expect(cache.size).toBe(2)
    expect(cache.get('a')).toBeUndefined()
  })

  it('propagates constructor validation', () => {
    expect(refusalOf(() => iamLRUCache<string>(0, 1000))).toMatchObject({ field: 'maxSize' })
    expect(refusalOf(() => iamLRUCache<string>(10, -1))).toMatchObject({ field: 'ttlMs' })
  })
})
