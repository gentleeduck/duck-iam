import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine'
import type { AccessControl } from '../../../core/types'
import { createIamNextMiddleware } from '../index'

// SECURITY: a string `pattern` is a prefix, not a substring. `rules.find` takes the first match, so substring
// matching would check `/admin/public-report` against the `/public` rule.
type Action = 'read'
type ResourceType = 'admin' | 'public'
type RoleId = 'reader'

/** Can read `public` and nothing else - the whole escalation turns on this. */
const reader: AccessControl.IRole<Action, ResourceType, RoleId> = {
  id: 'reader',
  name: 'Reader',
  permissions: [{ action: 'read', resource: 'public' }],
}

type Rule = { action: Action; pattern: string; resource: ResourceType }

function makeMiddleware(
  rules: readonly Rule[] = [
    // `/public` is listed first, as the more permissive rule usually is.
    { action: 'read', pattern: '/public', resource: 'public' },
    { action: 'read', pattern: '/admin', resource: 'admin' },
  ],
  basePath?: string,
) {
  const engine = new IamEngine<Action, ResourceType, RoleId>({
    adapter: new IamMemoryAdapter<Action, ResourceType, RoleId>({
      assignments: { u1: ['reader'] },
      roles: [reader],
    }),
    cacheTTL: 0,
  })
  const can = vi.spyOn(engine, 'can')
  const mw = createIamNextMiddleware<Action, ResourceType, RoleId>(engine, {
    ...(basePath !== undefined && { basePath }),
    getUserId: () => 'u1',
    rules: [...rules],
  })
  return { can, mw }
}

/** A request as Next hands it to a proxy: `nextUrl.pathname` is the path without the basePath and the locale. */
function nextRequest(url: string, routed: string): Request {
  return Object.assign(new Request(url), { nextUrl: new URL(routed, url) })
}

describe('next middleware: a string rule pattern matches as a prefix', () => {
  it('an admin path containing another rule pattern is still checked as admin', async () => {
    const { can, mw } = makeMiddleware()
    const res = await mw(new Request('https://example.com/admin/public-report'))

    // Denied: `reader` cannot read `admin`. Substring matching would check `public` and let it through.
    expect(res?.status).toBe(403)
    expect(can).toHaveBeenCalledTimes(1)
    expect(can.mock.calls[0]?.[2]).toMatchObject({ type: 'admin' })
  })

  it('the resource checked is decided by the prefix, not by which pattern appears first', async () => {
    // Asserted on the resource, since any denial, even a wrong one, satisfies a verdict-only check.
    const { can, mw } = makeMiddleware()
    await mw(new Request('https://example.com/admin/public/public/public'))
    expect(can.mock.calls[0]?.[2]).toMatchObject({ type: 'admin' })
  })

  it('a path that merely contains a pattern mid-string matches no rule', async () => {
    const { can, mw } = makeMiddleware()
    const res = await mw(new Request('https://example.com/notes/admin-draft'))

    // No rule matched, so the request passes on; this is only correct because matching is anchored.
    expect(res).toBeNull()
    expect(can).not.toHaveBeenCalled()
  })

  it('the ordinary prefix cases still match - the control', async () => {
    const { can, mw } = makeMiddleware()
    expect(await mw(new Request('https://example.com/public/index'))).toBeNull()
    expect(can.mock.calls[0]?.[2]).toMatchObject({ type: 'public' })

    const res = await mw(new Request('https://example.com/admin'))
    expect(res?.status).toBe(403)
    expect(can.mock.calls[1]?.[2]).toMatchObject({ type: 'admin' })
  })
})

// SECURITY: a `g` or `y` RegExp remembers where its last match ended, so it would miss every second request, and a
// request that matches no rule passes unchecked.
describe('next middleware: a RegExp rule pattern answers every request the same way', () => {
  it.each([
    ['g', /^\/admin/g],
    ['y', /\/admin/y],
    ['gi', /^\/ADMIN/gi],
  ])('with the `%s` flag', async (_flags, pattern) => {
    const engine = new IamEngine<Action, ResourceType, RoleId>({
      adapter: new IamMemoryAdapter<Action, ResourceType, RoleId>({
        assignments: { u1: ['reader'] },
        roles: [reader],
      }),
    })
    const mw = createIamNextMiddleware<Action, ResourceType, RoleId>(engine, {
      getUserId: () => 'u1',
      rules: [{ action: 'read', pattern, resource: 'admin' }],
    })

    const statuses: Array<number | undefined> = []
    for (let i = 0; i < 4; i++) statuses.push((await mw(new Request('https://example.com/admin')))?.status)
    expect(statuses).toEqual([403, 403, 403, 403])
  })
})

// SECURITY: the `y` flag matches only where the path starts. The copy that drops the flags, so a rule answers every
// request the same way, dropped that anchor too, and a lax rule listed first then matched a path a stricter rule
// after it was meant to check.
describe('next middleware: a sticky RegExp rule still matches only where the path starts', () => {
  const engine = () =>
    new IamEngine<Action, ResourceType, RoleId>({
      adapter: new IamMemoryAdapter<Action, ResourceType, RoleId>({ assignments: { u1: ['reader'] }, roles: [reader] }),
      cacheTTL: 0,
    })

  it.each([
    ['y', /\/public/y],
    ['gy', /\/public/gy],
    ['my, past an encoded line break', /\/public/my],
  ])('a lax `%s` rule listed first does not take a path that only holds its pattern', async (_label, pattern) => {
    const mw = createIamNextMiddleware<Action, ResourceType, RoleId>(engine(), {
      getUserId: () => 'u1',
      rules: [
        { action: 'read', pattern, resource: 'public' },
        { action: 'read', pattern: '/admin', resource: 'admin' },
      ],
    })
    for (let i = 0; i < 3; i++) {
      expect((await mw(new Request('https://example.com/admin/public')))?.status).toBe(403)
      expect((await mw(new Request('https://example.com/admin%0A/public')))?.status).toBe(403)
    }
  })

  it('control: the sticky rule still matches its own path, on every request', async () => {
    const mw = createIamNextMiddleware<Action, ResourceType, RoleId>(engine(), {
      getUserId: () => 'u1',
      rules: [
        { action: 'read', pattern: /\/public/y, resource: 'public' },
        { action: 'read', pattern: '/admin', resource: 'admin' },
      ],
    })
    const statuses: Array<number | undefined> = []
    for (let i = 0; i < 3; i++) statuses.push((await mw(new Request('https://example.com/public/a')))?.status)
    expect(statuses).toEqual([undefined, undefined, undefined])
  })
})

// SECURITY: a rule is read once, by name. The copy that drops a pattern's `g` or `y` flag spread the rule, which sees
// only its own enumerable keys, so a rule built from a class with getters, or from `Object.create(defaults)`, lost its
// action and scope: the action fell back to the one the method implies, and the scope to none, which a user banned at
// the rule's scope then passed.
describe('next middleware: a rule is read by name, whatever its shape', () => {
  type ScopedAction = 'read' | 'manage'
  const editor: AccessControl.IRole<ScopedAction, ResourceType, RoleId> = {
    id: 'reader',
    name: 'Reader',
    permissions: [{ action: 'read', resource: 'admin' }],
  }
  function middlewareFor(rule: unknown) {
    const engine = new IamEngine<ScopedAction, ResourceType, RoleId>({
      adapter: new IamMemoryAdapter<ScopedAction, ResourceType, RoleId>({
        assignments: { u1: ['reader'] },
        roles: [editor],
      }),
      cacheTTL: 0,
    })
    const can = vi.spyOn(engine, 'can')
    const mw = createIamNextMiddleware<ScopedAction, ResourceType, RoleId>(engine, {
      getUserId: () => 'u1',
      rules: [rule as never],
    })
    return { can, mw }
  }
  class ManageRule {
    get action() {
      return 'manage'
    }
    get pattern() {
      return /^\/admin/g
    }
    get resource() {
      return 'admin'
    }
    get scope() {
      return 'org-1'
    }
  }

  it.each([
    ['a class with getters', () => new ManageRule()],
    [
      'Object.create(defaults)',
      () =>
        Object.assign(Object.create({ action: 'manage', scope: 'org-1' }), { pattern: /^\/admin/y, resource: 'admin' }),
    ],
  ])('%s keeps its action and scope', async (_label, rule) => {
    const { can, mw } = middlewareFor(rule())
    expect((await mw(new Request('https://example.com/admin')))?.status).toBe(403)
    expect(can.mock.calls[0]?.[1]).toBe('manage')
    expect(can.mock.calls[0]?.[4]).toBe('org-1')
  })

  it('a rule is read once at setup, so a change to it later reaches nothing', async () => {
    const rule = { action: 'manage', pattern: '/admin', resource: 'admin' }
    const { can, mw } = middlewareFor(rule)
    rule.action = 'read'
    expect((await mw(new Request('https://example.com/admin')))?.status).toBe(403)
    expect(can.mock.calls[0]?.[1]).toBe('manage')
  })

  it('a pattern getter is read once, so the pattern checked at setup is the one matched', async () => {
    let reads = 0
    const rule = {
      action: 'read',
      get pattern() {
        reads++
        return reads === 1 ? '/admin' : '/admin/:path*'
      },
      resource: 'admin',
    }
    const { mw } = middlewareFor(rule)
    expect(reads).toBe(1)
    expect((await mw(new Request('https://example.com/admin/x')))?.status).toBeUndefined()
  })
})

// SECURITY: with a `basePath` or the Pages Router's `i18n`, the URL holds `/app/admin` or `/fr/admin` while Next serves
// the `/admin` page. A `/admin` rule matched on the URL let such a request through unchecked.
describe('next middleware: rules match the path the app routes on', () => {
  it.each([
    ['https://example.com/fr/admin', '/admin'],
    ['https://example.com/app/admin', '/admin'],
    ['https://example.com/app/fr/admin/users', '/admin/users'],
  ])('checks %s, which Next routes to %s, as admin', async (url, routed) => {
    const { can, mw } = makeMiddleware()
    const res = await mw(nextRequest(url, routed))
    expect(res?.status).toBe(403)
    expect(can.mock.calls[0]?.[2]).toMatchObject({ type: 'admin' })
  })

  it('takes the routed path first, so a rule on the URL cannot choose a laxer check', async () => {
    const { can, mw } = makeMiddleware([
      { action: 'read', pattern: '/fr', resource: 'public' },
      { action: 'read', pattern: '/admin', resource: 'admin' },
    ])
    expect((await mw(nextRequest('https://example.com/fr/admin', '/admin')))?.status).toBe(403)
    expect(can.mock.calls[0]?.[2]).toMatchObject({ type: 'admin' })
  })

  // SECURITY: 5.x checked `/app/settings` against the `/app/settings` rule. The `/settings` rule never matched there,
  // and must not loosen that check now that the routed path reaches it.
  it('runs the rule on the URL path too when it differs, and both must allow', async () => {
    const { can, mw } = makeMiddleware([
      { action: 'read', pattern: '/settings', resource: 'public' },
      { action: 'read', pattern: '/app/settings', resource: 'admin' },
    ])
    expect((await mw(nextRequest('https://example.com/app/settings', '/settings')))?.status).toBe(403)
    expect(can.mock.calls.map((call) => call[2])).toMatchObject([{ type: 'public' }, { type: 'admin' }])
  })

  it('still checks a rule written with the basePath, when no rule matches the routed path', async () => {
    // Such a rule matched in 5.x, so dropping it would let the request through after an upgrade.
    const { can, mw } = makeMiddleware([{ action: 'read', pattern: '/app/admin', resource: 'admin' }])
    expect((await mw(nextRequest('https://example.com/app/admin', '/admin')))?.status).toBe(403)
    expect(can).toHaveBeenCalledTimes(1)
  })

  it('refuses a routed path that is ambiguous', async () => {
    const { can, mw } = makeMiddleware()
    const res = await mw(nextRequest('https://example.com/fr/public', '/admin/..%2fpublic'))
    expect(res?.status).toBe(403)
    expect(can).not.toHaveBeenCalled()
  })
})

// SECURITY: with a basePath and the Pages Router's `i18n`, Next 16 hands middleware `/fr/app/fr/admin` for
// `/app/fr/admin` in any locale but the default one, and `nextUrl` reads it as `/app/fr/admin` with no basePath. A page
// at `/app/fr/admin` without a basePath reads the same, so only the app can say which one it is.
describe('next middleware: the basePath option', () => {
  const quirk = () =>
    Object.assign(new Request('https://example.com/fr/app/fr/admin/users'), {
      nextUrl: { basePath: '', locale: 'fr', pathname: '/app/fr/admin/users' },
    })

  it('takes the basePath and the locale off a path where Next left them', async () => {
    const { can, mw } = makeMiddleware(undefined, '/app')
    expect((await mw(quirk()))?.status).toBe(403)
    expect(can.mock.calls[0]?.[2]).toMatchObject({ type: 'admin' })
  })

  // SECURITY: Next reads the locale in any letter case, so `/app/FR/admin` is the French `/admin` page too.
  it('takes off the locale in any letter case', async () => {
    const { can, mw } = makeMiddleware(undefined, '/app')
    for (const written of ['FR', 'Fr']) {
      const req = Object.assign(new Request(`https://example.com/fr/app/${written}/admin`), {
        nextUrl: { basePath: '', locale: 'fr', pathname: `/app/${written}/admin` },
      })
      expect((await mw(req))?.status, written).toBe(403)
    }
    expect(can.mock.calls.map((call) => call[2])).toMatchObject([{ type: 'admin' }, { type: 'admin' }])
  })

  it('leaves a path alone where Next took the basePath off itself', async () => {
    // `/app/app/settings` is the page `/app/settings`: stripping `/app` again would check the `/settings` rule.
    const { can, mw } = makeMiddleware(
      [
        { action: 'read', pattern: '/settings', resource: 'public' },
        { action: 'read', pattern: '/app/settings', resource: 'admin' },
      ],
      '/app',
    )
    const req = Object.assign(new Request('https://example.com/app/app/settings'), {
      nextUrl: { basePath: '/app', locale: 'en', pathname: '/app/settings' },
    })
    expect((await mw(req))?.status).toBe(403)
    expect(can.mock.calls[0]?.[2]).toMatchObject({ type: 'admin' })
  })
})

// SECURITY: a string pattern is a plain path prefix. One written in Next's matcher syntax, as a glob or without a
// leading `/` matched no request, so every route under it went on to the page unchecked, with no notice.
describe('next middleware: a string rule that can match nothing is refused at setup', () => {
  function setupError(pattern: unknown): unknown {
    try {
      makeMiddleware([{ action: 'read', pattern: pattern as string, resource: 'admin' }])
    } catch (err) {
      return err
    }
    return undefined
  }

  it.each([
    ['matcher syntax', '/admin/:path*', 'matcher-syntax'],
    ['a named segment', '/orgs/:org/admin', 'matcher-syntax'],
    ['a regex group', '/admin/(.*)', 'matcher-syntax'],
    ['an optional group', '/admin{/:id}', 'matcher-syntax'],
    ['a Next dynamic segment', '/orgs/[orgId]/admin', 'matcher-syntax'],
    ['a Next catch-all segment', '/files/[...path]', 'matcher-syntax'],
    ['a Next optional catch-all segment', '/docs/[[...slug]]', 'matcher-syntax'],
    ['a named segment inside a segment', '/user-:id', 'matcher-syntax'],
    ['a glob', '/admin/*', 'glob'],
    ['a double glob', '/admin/**', 'glob'],
    ['no leading slash', 'admin', 'no-leading-slash'],
    ['an empty string', '', 'no-leading-slash'],
    ['a query', '/admin?tab=1', 'not-in-a-pathname'],
    ['a fragment', '/admin#top', 'not-in-a-pathname'],
    ['a percent sign', '/%61dmin', 'not-in-a-pathname'],
    ['a backslash', '/admin\\users', 'not-in-a-pathname'],
    ['a double slash', '/admin//users', 'not-canonical'],
    ['a dot segment', '/admin/../public', 'not-canonical'],
  ])('refuses %s', (_label, pattern, reason) => {
    const err = setupError(pattern)
    expect(err).toMatchObject({ code: 'IAM_SERVER_OPTION_INVALID' })
    expect((err as { meta: object }).meta).toMatchObject({
      fn: 'createIamNextMiddleware',
      framework: 'next',
      option: 'rules',
      reason,
    })
    expect((err as { meta: { detail: string } }).meta.detail).toContain(JSON.stringify(pattern))
  })

  it.each([
    ['a number', 42],
    ['nothing', undefined],
    ['an object', { source: '/admin' }],
  ])('refuses a pattern that is %s', (_label, pattern) => {
    expect(setupError(pattern)).toMatchObject({ code: 'IAM_SERVER_OPTION_INVALID', meta: { reason: 'not-a-pattern' } })
  })

  it.each([
    ['/'],
    ['/admin'],
    ['/admin/'],
    ['/admin/users'],
    ['/api/v1.2/reports'],
    ['/@me'],
    ['/a+b'],
    ['/my admin'],
    ['/caf\u00e9'],
    ['/at/12:30'],
  ])('control: still takes the plain prefix %s', (pattern) => {
    expect(setupError(pattern)).toBeUndefined()
  })

  it('control: still takes a RegExp, whatever it holds', () => {
    expect(() =>
      createIamNextMiddleware(new IamEngine({ adapter: new IamMemoryAdapter(), cacheTTL: 0 }), {
        getUserId: () => 'u1',
        rules: [{ pattern: /^\/admin(\/.*)?$/, resource: 'admin' }],
      }),
    ).not.toThrow()
  })
})

// SECURITY: Next answers `/admin/` with a redirect to `/admin`, so a `'/admin/'` rule never saw the admin index page.
describe('next middleware: a rule that ends in a slash covers the path without it', () => {
  it('checks /admin under a /admin/ rule', async () => {
    const { can, mw } = makeMiddleware([{ action: 'read', pattern: '/admin/', resource: 'admin' }])
    expect((await mw(new Request('https://example.com/admin')))?.status).toBe(403)
    expect(can).toHaveBeenCalledTimes(1)
  })

  it('a lax /x/ rule listed first does not take /x from the strict /x rule', async () => {
    // SECURITY: both rules run on `/x`, and both must allow, so the strict rule's deny holds.
    const { can, mw } = makeMiddleware([
      { action: 'read', pattern: '/x/', resource: 'public' },
      { action: 'read', pattern: '/x', resource: 'admin' },
    ])
    expect((await mw(new Request('https://example.com/x')))?.status).toBe(403)
    expect(can.mock.calls.map((c) => (c[2] as { type: string }).type)).toContain('admin')
  })

  it('a broad / rule listed after it does not take /admin from the /admin/ rule', async () => {
    const { can, mw } = makeMiddleware([
      { action: 'read', pattern: '/admin/', resource: 'admin' },
      { action: 'read', pattern: '/', resource: 'public' },
    ])
    expect((await mw(new Request('https://example.com/admin')))?.status).toBe(403)
    expect(can.mock.calls.map((c) => (c[2] as { type: string }).type)).toEqual(['admin'])
  })

  it('the / rule still runs on /admin beside the /admin/ rule, and both must allow', async () => {
    const { can, mw } = makeMiddleware([
      { action: 'read', pattern: '/admin/', resource: 'public' },
      { action: 'read', pattern: '/', resource: 'admin' },
    ])
    expect((await mw(new Request('https://example.com/admin')))?.status).toBe(403)
    expect(can.mock.calls.map((c) => (c[2] as { type: string }).type).sort()).toEqual(['admin', 'public'])
  })

  it('control: a path with one matching rule is checked once, by that rule', async () => {
    const { can, mw } = makeMiddleware([
      { action: 'read', pattern: '/admin/', resource: 'admin' },
      { action: 'read', pattern: '/', resource: 'public' },
    ])
    expect(await mw(new Request('https://example.com/public'))).toBeNull()
    expect((await mw(new Request('https://example.com/admin/users')))?.status).toBe(403)
    expect(can.mock.calls.map((c) => (c[2] as { type: string }).type)).toEqual(['public', 'admin'])
  })

  it('control: it still checks a path below it, and leaves /administrator alone', async () => {
    const { can, mw } = makeMiddleware([{ action: 'read', pattern: '/admin/', resource: 'admin' }])
    expect((await mw(new Request('https://example.com/admin/users')))?.status).toBe(403)
    expect(await mw(new Request('https://example.com/administrator'))).toBeNull()
    expect(can).toHaveBeenCalledTimes(1)
  })
})
