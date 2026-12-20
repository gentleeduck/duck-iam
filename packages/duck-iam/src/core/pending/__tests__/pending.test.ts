import { describe, expect, it, vi } from 'vitest'
import { createPending } from '../pending'
import type { Pending } from '../pending.types'

function sink() {
  return {
    invalidatePolicies: vi.fn(),
    invalidateRoles: vi.fn(),
    invalidateSubject: vi.fn(),
  }
}

describe('createPending', () => {
  it('records instead of invalidating', () => {
    const target = sink()
    const { cache, pending } = createPending(target)

    cache.invalidateSubject('u1')
    cache.invalidatePolicies()

    expect(target.invalidateSubject).not.toHaveBeenCalled()
    expect(target.invalidatePolicies).not.toHaveBeenCalled()
    expect(pending.size).toBe(2)
  })

  it('flush applies in record order, then empties', async () => {
    const target = sink()
    const order: string[] = []
    target.invalidateSubject.mockImplementation(() => order.push('subject'))
    target.invalidatePolicies.mockImplementation(() => order.push('policies'))
    const { cache, pending } = createPending(target)

    cache.invalidateSubject('u1')
    cache.invalidatePolicies()
    await pending.flush()

    expect(order).toEqual(['subject', 'policies'])
    expect(pending.size).toBe(0)
  })

  it('flush is idempotent', async () => {
    const target = sink()
    const { cache, pending } = createPending(target)

    cache.invalidateSubject('u1')
    await pending.flush()
    await pending.flush()

    expect(target.invalidateSubject).toHaveBeenCalledTimes(1)
  })

  it('de-duplicates the same subject recorded twice', async () => {
    const target = sink()
    const { cache, pending } = createPending(target)

    cache.invalidateSubject('u1')
    cache.invalidateSubject('u1')
    cache.invalidateSubject('u2')

    expect(pending.size).toBe(2)
    await pending.flush()
    expect(target.invalidateSubject).toHaveBeenCalledTimes(2)
  })

  it('keeps distinct role ids apart, and a bare invalidateRoles separate from a keyed one', () => {
    const { cache, pending } = createPending(sink())

    cache.invalidateRoles('admin')
    cache.invalidateRoles('editor')
    cache.invalidateRoles()
    cache.invalidateRoles()

    expect(pending.size).toBe(3)
  })

  it('passes the role id through on flush, and undefined for the bare form', async () => {
    const target = sink()
    const { cache, pending } = createPending(target)

    cache.invalidateRoles('admin')
    cache.invalidateRoles()
    await pending.flush()

    expect(target.invalidateRoles.mock.calls).toEqual([['admin'], [undefined]])
  })

  it('discard drops everything without applying', async () => {
    const target = sink()
    const { cache, pending } = createPending(target)

    cache.invalidateSubject('u1')
    pending.discard()
    await pending.flush()

    expect(target.invalidateSubject).not.toHaveBeenCalled()
    expect(pending.size).toBe(0)
  })

  it('peek exposes the buffer without draining it', () => {
    const { cache, pending } = createPending(sink())

    cache.invalidateSubject('u1')

    expect(pending.peek()).toEqual([{ kind: 'subject', subjectId: 'u1' }])
    expect(pending.size).toBe(1)
  })

  it('an invalidation recorded during flush survives into the next flush', async () => {
    // Appending to the batch being drained would lose the entry or loop forever.
    const target = sink()
    const { cache, pending } = createPending(target)
    target.invalidatePolicies.mockImplementation(() => cache.invalidateSubject('late'))

    cache.invalidatePolicies()
    await pending.flush()

    expect(target.invalidateSubject).not.toHaveBeenCalled()
    expect(pending.peek()).toEqual([{ kind: 'subject', subjectId: 'late' }])
  })
})

// The entries are already committed: dropping one on a broadcast failure leaves nodes allowing a revoked subject.
describe('flush() with a throwing target', () => {
  function throwingOn(kind: Pending.Invalidation['kind'] | 'none') {
    const applied: string[] = []
    const target: Pending.ICacheSink = {
      invalidatePolicies: () => {
        if (kind === 'policies') throw new Error('broadcast failed')
        applied.push('policies')
      },
      invalidateRoles: (roleId) => {
        if (kind === 'roles') throw new Error('broadcast failed')
        applied.push(`roles:${roleId}`)
      },
      invalidateSubject: (subjectId) => {
        if (kind === 'subject') throw new Error('broadcast failed')
        applied.push(`subject:${subjectId}`)
      },
    }
    return { applied, target }
  }

  function record(cache: Pending.ICacheSink) {
    cache.invalidateSubject('u1')
    cache.invalidatePolicies()
    cache.invalidateRoles('admin')
  }

  it('applies the entries after the failure instead of abandoning them', async () => {
    const { applied, target } = throwingOn('subject')
    const { cache, pending } = createPending(target)
    record(cache)
    await expect(pending.flush()).rejects.toThrow(AggregateError)
    expect(applied).toEqual(['policies', 'roles:admin'])
  })

  it('keeps the failed entry buffered so a retry re-applies exactly it', async () => {
    let fail = true
    const applied: string[] = []
    const { cache, pending } = createPending({
      invalidatePolicies: () => applied.push('policies'),
      invalidateRoles: (roleId) => applied.push(`roles:${roleId}`),
      invalidateSubject: (subjectId) => {
        if (fail) throw new Error('broadcast failed')
        applied.push(`subject:${subjectId}`)
      },
    })
    record(cache)
    await expect(pending.flush()).rejects.toThrow(/remain buffered/)
    expect(pending.size).toBe(1)
    expect(pending.peek()).toEqual([{ kind: 'subject', subjectId: 'u1' }])

    fail = false
    await pending.flush()
    // The retry applies only the failed entry; the two that succeeded are not re-broadcast.
    expect(applied).toEqual(['policies', 'roles:admin', 'subject:u1'])
    expect(pending.size).toBe(0)
  })

  it('reports every failure, not only the first', async () => {
    const { cache, pending } = createPending({
      invalidatePolicies: () => {
        throw new Error('policies failed')
      },
      invalidateRoles: () => {
        throw new Error('roles failed')
      },
      invalidateSubject: () => {
        throw new Error('subject failed')
      },
    })
    record(cache)
    const err = await pending.flush().catch((e: unknown) => e)
    expect(err).toBeInstanceOf(AggregateError)
    expect(err instanceof AggregateError ? err.errors.map((e) => String(e)) : []).toEqual([
      'Error: subject failed',
      'Error: policies failed',
      'Error: roles failed',
    ])
    expect(pending.size).toBe(3)
  })

  // An entry recorded mid-drain survives a sibling's throw and stays behind the failed entry's retry.
  it('preserves record order across a partial failure', async () => {
    let cacheRef: Pending.ICacheSink | undefined
    const { cache, pending } = createPending({
      invalidatePolicies: () => cacheRef?.invalidateRoles('late'),
      invalidateRoles: () => {},
      invalidateSubject: () => {
        throw new Error('broadcast failed')
      },
    })
    cacheRef = cache
    cache.invalidateSubject('u1')
    cache.invalidatePolicies()
    await expect(pending.flush()).rejects.toThrow(AggregateError)
    expect(pending.peek()).toEqual([
      { kind: 'subject', subjectId: 'u1' },
      { kind: 'roles', roleId: 'late' },
    ])
  })

  // Control: without it, the assertions above would pass on a flush that never cleared the buffer.
  it('control: a healthy target drains the whole buffer', async () => {
    const { applied, target } = throwingOn('none')
    const { cache, pending } = createPending(target)
    record(cache)
    await pending.flush()
    expect(applied).toEqual(['subject:u1', 'policies', 'roles:admin'])
    expect(pending.size).toBe(0)
  })
})

describe('flush() when the target throws', () => {
  function failingSink(failOn: (entry: string) => boolean) {
    const seen: string[] = []
    return {
      invalidatePolicies: vi.fn(() => {
        seen.push('policies')
        if (failOn('policies')) throw new Error('policies down')
      }),
      invalidateRoles: vi.fn((roleId?: string) => {
        seen.push(`roles:${roleId ?? ''}`)
        if (failOn(`roles:${roleId ?? ''}`)) throw new Error('roles down')
      }),
      invalidateSubject: vi.fn((subjectId: string) => {
        seen.push(`subject:${subjectId}`)
        if (failOn(`subject:${subjectId}`)) throw new Error('subject down')
      }),
      seen,
    }
  }

  it('rejects with an AggregateError naming the counts', async () => {
    const target = failingSink((e) => e === 'subject:u1')
    const { cache, pending } = createPending(target)
    cache.invalidateSubject('u1')
    cache.invalidatePolicies()
    await expect(pending.flush()).rejects.toThrow(/1 of 2 invalidations could not be applied/)
  })

  it('applies the entries that did not throw', async () => {
    const target = failingSink((e) => e === 'subject:u1')
    const { cache, pending } = createPending(target)
    cache.invalidateSubject('u1')
    cache.invalidatePolicies()
    await pending.flush().catch(() => {})
    expect(target.invalidatePolicies).toHaveBeenCalledOnce()
  })

  it('retains only the failed entry for a retry', async () => {
    const target = failingSink((e) => e === 'subject:u1')
    const { cache, pending } = createPending(target)
    cache.invalidateSubject('u1')
    cache.invalidatePolicies()
    await pending.flush().catch(() => {})
    expect(pending.peek()).toEqual([{ kind: 'subject', subjectId: 'u1' }])
  })

  it('a retry against a healthy target applies the tail and empties the buffer', async () => {
    const target = failingSink((e) => e === 'subject:u1')
    const { cache, pending } = createPending(target)
    cache.invalidateSubject('u1')
    cache.invalidatePolicies()
    await pending.flush().catch(() => {})

    const healthy = sink()
    const retry = createPending(healthy)
    for (const entry of pending.peek()) {
      if (entry.kind === 'subject') retry.cache.invalidateSubject(entry.subjectId)
      else if (entry.kind === 'policies') retry.cache.invalidatePolicies()
      else retry.cache.invalidateRoles(entry.roleId)
    }
    await retry.pending.flush()
    expect(healthy.invalidateSubject).toHaveBeenCalledWith('u1')
    expect(retry.pending.size).toBe(0)
  })

  it('does not double-buffer an entry recorded again during the drain', async () => {
    const target = failingSink((e) => e === 'subject:u1')
    const { cache, pending } = createPending(target)
    cache.invalidateSubject('u1')
    await pending.flush().catch(() => {})
    cache.invalidateSubject('u1')
    expect(pending.size).toBe(1)
  })

  // Control: proves the assertions above are about the failure, not a flush that never drains.
  it('retains nothing when every entry applies', async () => {
    const target = failingSink(() => false)
    const { cache, pending } = createPending(target)
    cache.invalidateSubject('u1')
    cache.invalidatePolicies()
    await pending.flush()
    expect(pending.size).toBe(0)
  })
})

describe('buffered mutation events', () => {
  const event = (roleId: string) => ({ at: 1, roleId, subjectId: 'u1', type: 'role.assigned' as const })

  it('are counted and shown apart from the invalidations, until a flush drains them', async () => {
    const seen: string[] = []
    const { cache, mutations, pending } = createPending(sink(), (e) => void seen.push(e.type))
    cache.invalidateSubject('u1')
    mutations.emit(event('a'))
    mutations.emit(event('b'))

    expect({ invalidations: pending.size, mutations: pending.mutationSize }).toEqual({ invalidations: 1, mutations: 2 })
    expect(pending.peekMutations()).toEqual([event('a'), event('b')])
    expect(pending.peekMutations()).not.toBe(pending.peekMutations())
    expect(seen).toEqual([])

    await pending.flush()
    expect(seen).toEqual(['role.assigned', 'role.assigned'])
    expect(pending.mutationSize).toBe(0)
  })

  it('are kept with no handler, so the caller can still read them', async () => {
    const { mutations, pending } = createPending(sink())
    mutations.emit(event('a'))
    expect(pending.peekMutations()).toEqual([event('a')])
    await pending.flush()
    expect(pending.mutationSize).toBe(0)
  })

  // Retrying is for invalidations: a broken observer must not keep the transaction's caches stale.
  it('one whose handler throws is logged and dropped, and the rest still go out', async () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const target = sink()
      const seen: string[] = []
      const { cache, mutations, pending } = createPending(target, (e) => {
        if ('roleId' in e && e.roleId === 'a') throw new Error('history down')
        seen.push('roleId' in e && e.roleId ? e.roleId : '')
      })
      cache.invalidateSubject('u1')
      mutations.emit(event('a'))
      mutations.emit(event('b'))
      await pending.flush()

      expect(target.invalidateSubject).toHaveBeenCalledWith('u1')
      expect(seen).toEqual(['b'])
      expect(error).toHaveBeenCalledTimes(1)
      expect({ invalidations: pending.size, mutations: pending.mutationSize }).toEqual({
        invalidations: 0,
        mutations: 0,
      })
    } finally {
      error.mockRestore()
    }
  })
})

describe('peek() is a copy', () => {
  function pushInto(arr: unknown, value: unknown): void {
    if (Array.isArray(arr)) arr.push(value)
  }

  it('injecting into the peeked array does not reach the buffer', () => {
    const { cache, pending } = createPending(sink())
    cache.invalidateSubject('u1')
    const peeked = pending.peek()
    pushInto(peeked, { kind: 'policies' })
    expect(peeked).toHaveLength(2)
    expect(pending.size).toBe(1)
  })

  it('hands out a fresh array each read', () => {
    const { cache, pending } = createPending(sink())
    cache.invalidateSubject('u1')
    expect(pending.peek()).not.toBe(pending.peek())
  })

  // Control: the copy carries the buffered entries.
  it('returns what was recorded', () => {
    const { cache, pending } = createPending(sink())
    cache.invalidateSubject('u1')
    expect(pending.peek()).toEqual([{ kind: 'subject', subjectId: 'u1' }])
  })
})
