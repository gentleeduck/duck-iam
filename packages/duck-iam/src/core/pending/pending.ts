import type { IamEngineTypes } from '../engine/engine.types'
import type { Pending } from './pending.types'

/** Two invalidations are the same entry when they name the same cache key. */
function sameEntry<TRole extends string>(a: Pending.Invalidation<TRole>, b: Pending.Invalidation<TRole>): boolean {
  if (a.kind === 'subject') return b.kind === 'subject' && a.subjectId === b.subjectId
  if (a.kind === 'roles') return b.kind === 'roles' && a.roleId === b.roleId
  return b.kind === 'policies'
}

/**
 * Where `flush()` sends each entry. A call clears at once and may return the broadcast: a rejection, as a throw, keeps
 * the entry for the next flush. A broadcast that may hang should be bounded by the target, as the engine's is.
 */
export interface IFlushTarget<TRole extends string = string> {
  invalidatePolicies(): unknown
  invalidateRoles(roleId?: TRole): unknown
  invalidateSubject(subjectId: string): unknown
}

/** Sends one entry to `sink`, returning what the call returned. */
function sendTo<TRole extends string>(sink: IFlushTarget<TRole>, entry: Pending.Invalidation<TRole>): unknown {
  if (entry.kind === 'subject') return sink.invalidateSubject(entry.subjectId)
  if (entry.kind === 'policies') return sink.invalidatePolicies()
  return sink.invalidateRoles(entry.roleId)
}

/** A copy a caller can change without changing the entry the flush applies. */
function entryCopy<TRole extends string>(entry: Pending.Invalidation<TRole>): Pending.Invalidation<TRole> {
  return { ...entry }
}

/** A copy a caller can change without changing the event `onMutation` receives. */
function eventCopy<TRole extends string, TScope extends string>(
  event: IamEngineTypes.IMutationEvent<TRole, TScope>,
): IamEngineTypes.IMutationEvent<TRole, TScope> {
  return event.type === 'attributes.set' ? { ...event, keys: [...event.keys] } : { ...event }
}

/**
 * Buffering `cache` and `mutations` sinks for `createAdmin`, plus the {@link Pending.Effects} to flush after commit.
 * Invalidations de-duplicate; mutation events do not, since each write is a distinct history entry.
 * `forget`, when given, gets each entry `discard()` drops: the caches in this process to clear after a rollback.
 * `retracted`, when given, gets each event `discard()` drops, as a nested transaction takes back what it handed the
 * one it is nested in.
 */
export function createPending<TRole extends string = string, TScope extends string = string>(
  target: IFlushTarget<TRole>,
  onMutation?: (event: IamEngineTypes.IMutationEvent<TRole, TScope>) => void | Promise<void>,
  forget?: Pending.ICacheSink<TRole>,
  retracted?: (event: IamEngineTypes.IMutationEvent<TRole, TScope>) => void,
): {
  cache: Pending.ICacheSink<TRole>
  mutations: Pending.IMutationSink<TRole, TScope>
  pending: Pending.Effects<TRole, TScope>
} {
  let buffer: Pending.Invalidation<TRole>[] = []
  let mutationBuffer: IamEngineTypes.IMutationEvent<TRole, TScope>[] = []

  const record = (entry: Pending.Invalidation<TRole>): void => {
    if (!buffer.some((b) => sameEntry(b, entry))) buffer.push(entry)
  }

  return {
    cache: {
      invalidatePolicies: () => record({ kind: 'policies' }),
      invalidateRoles: (roleId) => record({ kind: 'roles', ...(roleId !== undefined && { roleId }) }),
      invalidateSubject: (subjectId) => record({ kind: 'subject', subjectId }),
    },
    mutations: {
      emit: (event) => {
        // Buffered even with no handler, so `peekMutations()` still reports what the transaction did.
        mutationBuffer.push(event)
      },
      retract: (event) => {
        const at = mutationBuffer.lastIndexOf(event)
        if (at !== -1) mutationBuffer.splice(at, 1)
      },
    },
    pending: {
      discard: () => {
        const dropped = buffer
        const droppedEvents = mutationBuffer
        buffer = []
        mutationBuffer = []
        if (retracted !== undefined) for (const event of droppedEvents) retracted(event)
        // SECURITY: an engine that read on the transaction's connection, as on one SQLite connection, cached the
        // rows rolled back, such as a grant that never happened.
        if (forget === undefined) return
        for (const entry of dropped) {
          try {
            sendTo(forget, entry)
          } catch (err) {
            try {
              console.error('[@gentleduck/iam:pending] a cache clear on discard() threw', err)
            } catch {
              /* last-resort: give up logging */
            }
          }
        }
      },
      flush: async () => {
        // Swap the buffer out first, so an invalidation recorded during the drain lands in the next batch.
        const draining = buffer
        buffer = []
        // SECURITY: every entry is sent before any broadcast is awaited. Each send clears this engine at once, and
        // awaiting one broadcast first left every later entry, a revoke say, still allowed here while it hung.
        const sending: Promise<unknown>[] = []
        for (const entry of draining) {
          try {
            sending.push(Promise.resolve(sendTo(target, entry)))
          } catch (err) {
            sending.push(Promise.reject(err))
          }
        }
        const failed: Pending.Invalidation<TRole>[] = []
        const errors: unknown[] = []
        const outcomes = await Promise.allSettled(sending)
        for (const [i, outcome] of outcomes.entries()) {
          // SECURITY: the transaction already committed, so a dropped entry leaves every node's cache on
          // pre-commit state. Keep it and apply the rest. A broadcast that failed or timed out lands here too.
          if (outcome.status === 'fulfilled') continue
          failed.push(draining[i] as Pending.Invalidation<TRole>)
          errors.push(outcome.reason)
        }
        // Events drain after invalidations so consumers read fresh caches, and drain even if one failed: the
        // transaction committed.
        const emitting = mutationBuffer
        mutationBuffer = []
        if (onMutation) {
          for (const event of emitting) {
            // Logged, not re-buffered: retries exist for invalidations, and a buggy observer must not block them.
            try {
              await onMutation(event)
            } catch (err) {
              try {
                console.error('[@gentleduck/iam:pending] onMutation hook threw - swallowed on flush', err)
              } catch {
                /* last-resort: give up logging */
              }
            }
          }
        }
        if (failed.length > 0) {
          buffer = [...failed, ...buffer.filter((b) => !failed.some((f) => sameEntry(f, b)))]
          throw new AggregateError(
            errors,
            `[@gentleduck/iam:pending] ${failed.length} of ${draining.length} invalidations could not be applied and remain buffered - retry flush()`,
          )
        }
      },
      get mutationSize() {
        return mutationBuffer.length
      },
      // SECURITY: copies of each entry, not of the list alone. `readonly` erases at runtime, and an entry edited in
      // place changed what the flush cleared, which could leave a revoked role cached.
      peek: () => buffer.map(entryCopy),
      peekMutations: () => mutationBuffer.map(eventCopy),
      get size() {
        return buffer.length
      },
    },
  }
}
