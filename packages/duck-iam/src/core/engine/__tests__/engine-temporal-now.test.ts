import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

// The engine auto-injects `environment.now`, so temporal policies work without a caller-supplied clock.

type Action = 'sendMessages'
type ResourceType = 'message'
type RoleId = 'member'

const NOW = Date.now()
const FUTURE_ISO = new Date(NOW + 60_000).toISOString()
const PAST_ISO = new Date(NOW - 60_000).toISOString()

const memberRole: AccessControl.IRole<Action, ResourceType, RoleId> = {
  id: 'member',
  name: 'Member',
  permissions: [{ action: 'sendMessages', resource: 'message' }],
}

// Denies while `timedOutUntil` is in the future; the passthrough allow keeps the policy from blocking under `and`.
const timeoutPolicy: AccessControl.IPolicy<Action, ResourceType, RoleId> = {
  id: 'timeout-mute',
  name: 'Timeout Mute',
  algorithm: 'deny-overrides',
  targets: { actions: ['sendMessages'] },
  rules: [
    {
      id: 'deny-while-timed-out',
      effect: 'deny',
      priority: 10,
      actions: ['sendMessages'],
      resources: ['*'],
      conditions: {
        all: [{ field: 'subject.attributes.timedOutUntil', operator: 'after', value: '$environment.now' }],
      },
    },
    {
      id: 'passthrough',
      effect: 'allow',
      priority: 1,
      actions: ['sendMessages'],
      resources: ['*'],
      conditions: { all: [] },
    },
  ],
}

function makeEngine() {
  const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId>({
    policies: [timeoutPolicy],
    roles: [memberRole],
    assignments: { 'u-future': ['member'], 'u-past': ['member'], 'u-none': ['member'] },
    attributes: {
      'u-future': { timedOutUntil: FUTURE_ISO },
      'u-past': { timedOutUntil: PAST_ISO },
      'u-none': {},
    },
  })
  return new IamEngine<Action, ResourceType, RoleId>({ adapter })
}

describe('engine auto-injects environment.now for temporal policies', () => {
  const msg = { type: 'message' as const, id: 'm-1', attributes: {} }

  it('denies a still-timed-out member without any caller-supplied clock', async () => {
    const engine = makeEngine()
    expect(await engine.can('u-future', 'sendMessages', msg)).toBe(false)
  })

  it('allows a member whose timeout has already expired', async () => {
    const engine = makeEngine()
    expect(await engine.can('u-past', 'sendMessages', msg)).toBe(true)
  })

  it('allows a member who was never timed out', async () => {
    const engine = makeEngine()
    expect(await engine.can('u-none', 'sendMessages', msg)).toBe(true)
  })

  it('lets an explicit environment.now win over the injected clock', async () => {
    const engine = makeEngine()
    // Pin the clock far in the future so u-future's timeout is now in the past.
    const farFuture = { now: Date.parse(FUTURE_ISO) + 60_000 }
    expect(await engine.can('u-future', 'sendMessages', msg, farFuture)).toBe(true)
  })
})

// A clock pinned in seconds compiled and ran: compared with dates in milliseconds, a deny while a timeout lasts never
// fired, and an expired share link still opened. No real clock reads under 1e11 ms, a moment in March 1973, so the
// engine says so, once.
describe('a clock pinned in seconds', () => {
  const msg = { type: 'message' as const, id: 'm-1', attributes: {} }
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('is reported once for each engine, and the check reads it as given', async () => {
    const warned: string[] = []
    vi.spyOn(console, 'warn').mockImplementation((line: unknown) => void warned.push(String(line)))
    const engine = makeEngine()
    const seconds = { now: Math.floor(NOW / 1000) }
    // Read as 1970, so the timeout, a date in milliseconds, is after it and denies; a check that a date is before
    // the clock would not fire.
    expect(await engine.can('u-future', 'sendMessages', msg, seconds)).toBe(false)
    expect(await engine.can('u-past', 'sendMessages', msg, seconds)).toBe(false)
    await engine.authorize({
      action: 'sendMessages',
      environment: seconds,
      resource: msg,
      subject: { attributes: {}, id: 'u-none', roles: ['member'] },
    })
    expect(warned).toHaveLength(1)
    expect(warned[0]).toContain(`environment.now is ${seconds.now}`)
    expect(warned[0]).toContain('milliseconds')
    await makeEngine().can('u-future', 'sendMessages', msg, seconds)
    expect(warned).toHaveLength(2)
  })

  it('CONTROL: one in milliseconds, or none, is not', async () => {
    const warned: string[] = []
    vi.spyOn(console, 'warn').mockImplementation((line: unknown) => void warned.push(String(line)))
    const engine = makeEngine()
    expect(await engine.can('u-future', 'sendMessages', msg, { now: NOW })).toBe(false)
    expect(await engine.can('u-future', 'sendMessages', msg)).toBe(false)
    expect(warned).toEqual([])
  })
})
