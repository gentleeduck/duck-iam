import { afterEach, describe, expect, it, vi } from 'vitest'
import type { IamClient } from '../../../core/types'
import { IamAccessClient } from '../index'

type A = 'read' | 'create' | 'delete' | ''
type R = 'post' | 'comment'
type S = 'org-1'

// Only a literal `true` grants, and `can`, `allowedActions`, and `hasAnyOn` must agree on that.
describe('vanilla client: a non-boolean map value denies', () => {
  // Built the way a hostile map actually arrives: unvalidated server JSON.
  const hostile: IamClient.PartialPermissionMap<A, R, S> = JSON.parse(
    '{"read:post":"false","create:post":1,"delete:post":"true"}',
  )

  it('can() denies each of them', () => {
    const c = new IamAccessClient<A, R, S>(hostile)
    expect(c.can('read', 'post')).toBe(false)
    expect(c.can('create', 'post')).toBe(false)
    expect(c.can('delete', 'post')).toBe(false)
  })

  it('allowedActions() lists none of them', () => {
    expect(new IamAccessClient<A, R, S>(hostile).allowedActions('post')).toEqual([])
  })

  it('hasAnyOn() is false', () => {
    expect(new IamAccessClient<A, R, S>(hostile).hasAnyOn('post')).toBe(false)
  })

  // Control: a literal `true` grants through all three readers.
  it('a literal true grants through every reader', () => {
    const c = new IamAccessClient<A, R, S>({ 'read:post': true })
    expect(c.can('read', 'post')).toBe(true)
    expect(c.allowedActions('post')).toEqual(['read'])
    expect(c.hasAnyOn('post')).toBe(true)
  })
})

// `iamBuildPermissionKey` treats `''` as a real segment, so all three readers must.
describe('vanilla client: an empty-string action', () => {
  const c = new IamAccessClient<A, R, S>({ ':post': true })

  it('can() honours it', () => {
    expect(c.can('', 'post')).toBe(true)
  })

  it('allowedActions() keeps it', () => {
    expect(c.allowedActions('post')).toEqual([''])
  })

  it('hasAnyOn() agrees with allowedActions()', () => {
    expect(c.hasAnyOn('post')).toBe(true)
  })
})

// `Readonly` erases at runtime, so a live map would let an edit grant without `update()` or a notification.
describe('vanilla client: the permissions getter is a copy', () => {
  function grantInto(map: unknown, key: string): void {
    if (typeof map === 'object' && map !== null) Reflect.set(map, key, true)
  }

  it('mutating the view does not grant', () => {
    const c = new IamAccessClient<A, R, S>({ 'read:post': true })
    grantInto(c.permissions, 'delete:post')
    expect(c.can('delete', 'post')).toBe(false)
  })

  it('mutating the view does not skip subscribers', () => {
    const c = new IamAccessClient<A, R, S>({ 'read:post': true })
    const listener = vi.fn()
    c.subscribe(listener)
    grantInto(c.permissions, 'delete:post')
    expect(listener).not.toHaveBeenCalled()
  })

  it('hands out a fresh object each read', () => {
    const c = new IamAccessClient<A, R, S>({ 'read:post': true })
    expect(c.permissions).not.toBe(c.permissions)
  })

  // Control: the copy carries the real contents, and `update()` still works.
  it('reflects the current map and notifies through update()', () => {
    const c = new IamAccessClient<A, R, S>({ 'read:post': true })
    const listener = vi.fn()
    c.subscribe(listener)
    expect(c.permissions).toEqual({ 'read:post': true })
    c.update({ 'delete:post': true })
    expect(c.can('delete', 'post')).toBe(true)
    expect(listener).toHaveBeenCalled()
  })
})

// SECURITY: fetch follows a redirect by default, so a signed-out session sent to the sign-in page got that page: its
// HTML threw a bare SyntaxError, and a JSON body that is no permission map, as `{ user: null }`, gave a client that
// denies everything without a word. Each is the coded error now, as a non-2xx status is.
describe('vanilla client: fromServer refuses an answer that is no permission map', () => {
  const realFetch = globalThis.fetch
  afterEach(() => {
    globalThis.fetch = realFetch
  })

  function answer(response: Partial<Response>) {
    const spy = vi.fn(async (_url: string, _init?: RequestInit) => response as Response)
    globalThis.fetch = spy as unknown as typeof fetch
    return spy
  }
  async function refusal(): Promise<{ code?: string; meta?: { status?: number } }> {
    return IamAccessClient.fromServer('/api/permissions').then(
      () => ({}),
      (e: unknown) => e as { code?: string; meta?: { status?: number } },
    )
  }
  const json = (body: unknown) => async () => body
  const html = async () => {
    throw new SyntaxError('Unexpected token < in JSON at position 0')
  }

  it('asks fetch not to follow a redirect', async () => {
    const spy = answer({ json: json({}), ok: true, status: 200 })
    await IamAccessClient.fromServer('/api/permissions')
    expect(spy.mock.calls[0]?.[1]?.redirect).toBe('manual')
  })

  it.each([
    ['a redirect, as Node and Bun answer one', { json: json({}), ok: false, status: 302, type: 'basic' }, 302],
    ['a redirect, as a browser answers one', { json: json({}), ok: false, status: 0, type: 'opaqueredirect' }, 0],
    ['a sign-in page in HTML', { json: html, ok: true, status: 200 }, 200],
    ['JSON that is no object', { json: json([{ 'read:post': true }]), ok: true, status: 200 }, 200],
    ['JSON null', { json: json(null), ok: true, status: 200 }, 200],
    ['an object of something else', { json: json({ user: null }), ok: true, status: 200 }, 200],
    ['a map with a value that is no boolean', { json: json({ 'read:post': 'true' }), ok: true, status: 200 }, 200],
  ] as const)('refuses %s with the coded error', async (_label, response, status) => {
    answer(response as unknown as Partial<Response>)
    const err = await refusal()
    expect(err.code).toBe('IAM_CLIENT_PERMISSIONS_FETCH_FAILED')
    expect(err.meta?.status).toBe(status)
  })

  it('control: a permission map is taken, an empty one too', async () => {
    answer({ json: json({ 'delete:post': false, 'read:post': true }), ok: true, status: 200 })
    const client = await IamAccessClient.fromServer<A, R, S>('/api/permissions')
    expect(client.can('read', 'post')).toBe(true)
    expect(client.can('delete', 'post')).toBe(false)
    answer({ json: json({}), ok: true, status: 200 })
    expect((await IamAccessClient.fromServer<A, R, S>('/api/permissions')).can('read', 'post')).toBe(false)
  })

  it("control: the caller's own redirect setting is kept", async () => {
    const spy = answer({ json: json({}), ok: true, status: 200 })
    await IamAccessClient.fromServer('/api/permissions', { redirect: 'error' })
    expect(spy.mock.calls[0]?.[1]?.redirect).toBe('error')
  })
})
