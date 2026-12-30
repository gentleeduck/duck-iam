import { describe, expect, expectTypeOf, it, vi } from 'vitest'
import { hasIamErrorCode, type IamError, metaOf } from '../../errors'
import { evaluate } from '../../evaluate/evaluate'
import { rolesToPolicy } from '../../rbac'
import type { AccessControl, DotPath, IamPrimitives, IamRequest } from '../../types'
import { definePolicy } from '../policy'
import { defineRole } from '../role'
import { defineRule } from '../rule'
import { When, when } from '../when'

function thrown(fn: () => unknown): unknown {
  try {
    fn()
    throw new Error('expected fn to throw')
  } catch (err) {
    return err
  }
}

// Authoring mistakes that still build but mean something else, often no condition at all.
// Each case asserts the engine's verdict, not the emitted shape.

const REQUEST = (attributes: IamPrimitives.Attributes, roles: string[] = []): IamRequest.IAccessRequest => ({
  action: 'update',
  resource: { attributes: { ownerId: 'someone-else' }, type: 'post' },
  subject: { attributes, id: 'u1', roles },
})

function verdict(rules: AccessControl.IRule[], request: IamRequest.IAccessRequest): boolean {
  return evaluate([{ algorithm: 'deny-overrides', id: 'p', name: 'p', rules }], request, 'deny', 'and').allowed
}

// Returning a reusable group from the callback must keep it; dropping it leaves `{ all: [] }`, an unconditional grant.
describe('a condition callback that returns a different builder', () => {
  const ownerOrAdmin = () => when().or((o) => o.isOwner().role('admin'))

  it('keeps the returned group on a rule instead of granting unconditionally', () => {
    const rule = defineRule('post.update')
      .allow()
      .on('update')
      .of('post')
      .when(() => ownerOrAdmin())
      .build()

    expect(verdict([rule], REQUEST({}, ['reader'])), 'a stranger must not be allowed').toBe(false)
    expect(verdict([rule], REQUEST({}, ['admin']))).toBe(true)
  })

  it('keeps it on `whenAny` too', () => {
    const rule = defineRule('post.update')
      .allow()
      .on('update')
      .of('post')
      .whenAny(() => when().role('admin'))
      .build()

    expect(verdict([rule], REQUEST({}, ['reader']))).toBe(false)
    expect(verdict([rule], REQUEST({}, ['admin']))).toBe(true)
  })

  it('keeps it on a role permission, where an empty group grants the permission outright', () => {
    const role = defineRole('editor')
      .grantWhen('update', 'post', () => when().attr('department', 'eq', 'engineering'))
      .build()
    const rbac = rolesToPolicy([role])

    expect(verdict([...rbac.rules], REQUEST({ department: 'sales' }, ['editor']))).toBe(false)
    expect(verdict([...rbac.rules], REQUEST({ department: 'engineering' }, ['editor']))).toBe(true)
  })

  it('keeps it on a policy-level inline rule', () => {
    const policy = definePolicy('posts')
      .algorithm('deny-overrides')
      .rule('post.update', (r) =>
        r
          .allow()
          .on('update')
          .of('post')
          .when(() => when().role('admin')),
      )
      .build()

    expect(verdict([...policy.rules], REQUEST({}, ['reader']))).toBe(false)
    expect(verdict([...policy.rules], REQUEST({}, ['admin']))).toBe(true)
  })

  it('a rule callback that returns nothing, as plain JavaScript may, still keeps the rule', () => {
    const write = ((r: ReturnType<typeof defineRule>) => {
      r.deny().on('update').of('post')
    }) as unknown as Parameters<ReturnType<typeof definePolicy>['rule']>[1]
    const policy = definePolicy('posts').algorithm('deny-overrides').rule('post.update', write).build()

    expect(policy.rules).toMatchObject([
      { actions: ['update'], effect: 'deny', id: 'post.update', resources: ['post'] },
    ])
  })

  it('refuses the ambiguous chain rather than silently picking one half', () => {
    // Conditions on the given builder and a different returned one cannot both be kept.
    const err = thrown(() =>
      defineRule('post.update')
        .allow()
        .on('update')
        .of('post')
        .when((w) => {
          w.role('editor')
          return when().role('admin')
        })
        .build(),
    )
    expect(hasIamErrorCode(err, 'IAM_BUILDER_WHEN_GROUP_CONFLICT')).toBe(true)
  })

  it('the ordinary chain, which returns the builder it was given, is untouched', () => {
    const rule = defineRule('post.update')
      .allow()
      .on('update')
      .of('post')
      .when((w) => w.role('admin'))
      .build()

    expect(verdict([rule], REQUEST({}, ['reader']))).toBe(false)
    expect(verdict([rule], REQUEST({}, ['admin']))).toBe(true)
  })
})

// SECURITY: a list is compared element by element as given, so a `$`-path the list's type offered was that text: a deny
// written as `in(field, ['$resource.attributes.tier'])` never matched, and tsc said nothing.
describe('the list in() takes', () => {
  type Tier = 'free' | 'pro'
  interface ICtx {
    action: string
    subject: {
      id: string
      roles: Array<'admin' | 'editor'>
      attributes: { level: number; note: string; teams: string[]; tier: Tier }
    }
    resource: { type: string; attributes: { tier: Tier } }
  }
  const typed = () => new When<string, string, 'admin' | 'editor', string, ICtx>()

  it("holds the field's own values, and a list field's elements", () => {
    const group = typed()
      .in('subject.attributes.tier', ['free', 'pro'])
      .in('subject.attributes.level', [1, 2])
      .in('subject.attributes.teams', ['red'])
      .in('subject.roles', ['admin'])
      .buildAll()
    expect(group.all).toHaveLength(4)
    expectTypeOf<DotPath.ListValue<ICtx, 'subject.attributes.tier'>>().toEqualTypeOf<Tier>()
    expectTypeOf<DotPath.ListValue<ICtx, 'subject.attributes.teams'>>().toEqualTypeOf<string>()
    expectTypeOf<DotPath.ListValue<ICtx, 'subject.roles'>>().toEqualTypeOf<'admin' | 'editor'>()
    expectTypeOf<
      DotPath.ListValue<DotPath.IDefaultContext, 'subject.attributes.tier'>
    >().toEqualTypeOf<IamPrimitives.Scalar>()
  })

  it('offers no $-path, and takes no value of another type', () => {
    const w = typed()
    // @ts-expect-error - a $-path in a list is that text, so it is no tier
    w.in('subject.attributes.tier', ['$resource.attributes.tier'])
    // @ts-expect-error - level holds a number
    w.in('subject.attributes.level', ['not-a-number'])
    // @ts-expect-error - a role the context does not name
    w.in('subject.roles', ['viewer'])
    expect(w.buildAll().all).toHaveLength(3)
  })
})

// Rules built from one reusable group must not share its array: the engine freezes the policies it loads.
describe('an emitted condition group is a snapshot, not a window', () => {
  it('does not grow when the builder is chained afterwards', () => {
    const w = when().role('admin')
    const group = w.buildAll()
    w.role('root')
    expect(group.all).toHaveLength(1)
  })

  it('gives each build call its own array', () => {
    const w = when().role('admin')
    expect(w.buildAll().all).not.toBe(w.buildAll().all)
    expect(w.buildAny().any).not.toBe(w.buildAll().all)
  })

  it('survives one holder freezing what it was given', () => {
    const shared = when().role('admin')
    const first = shared.buildAll()
    Object.freeze(first.all)
    // Freezing one rule's group must leave the shared builder usable for the next rule.
    expect(() => shared.role('root')).not.toThrow()
    expect(shared.buildAll().all).toHaveLength(2)
    expect(first.all).toHaveLength(1)
  })
})

// A zero-argument variadic helper builds `in: []`, which matches nothing and so disables a deny rule.
describe('a variadic helper called with nothing to match', () => {
  it.each(['roles', 'scopes', 'resourceType'] as const)('refuses `%s()`', (method) => {
    const err = thrown(() => when()[method]())
    expect(hasIamErrorCode(err, 'IAM_BUILDER_WHEN_EMPTY_LIST')).toBe(true)
    expect(metaOf(err as IamError<'IAM_BUILDER_WHEN_EMPTY_LIST'>, 'IAM_BUILDER_WHEN_EMPTY_LIST').method).toBe(method)
  })

  it('the deny rule that used to disappear now cannot be written by accident', () => {
    const err = thrown(() =>
      defineRule('deny-banned')
        .deny()
        .on('update')
        .of('post')
        .when((w) => w.roles())
        .build(),
    )
    expect(hasIamErrorCode(err, 'IAM_BUILDER_WHEN_EMPTY_LIST')).toBe(true)
    expect(metaOf(err as IamError<'IAM_BUILDER_WHEN_EMPTY_LIST'>, 'IAM_BUILDER_WHEN_EMPTY_LIST').method).toBe('roles')
  })

  it('an explicitly empty list is still allowed - that one may be computed', () => {
    // A computed `in` list may legitimately be empty; only the zero-argument helper call is refused.
    const rule = defineRule('r')
      .deny()
      .on('update')
      .of('post')
      .when((w) => w.in('subject.roles', []))
      .build()
    expect(verdict([rule], REQUEST({}, ['admin']))).toBe(false)
  })

  it('one argument is a normal call', () => {
    const rule = defineRule('r')
      .allow()
      .on('update')
      .of('post')
      .when((w) => w.roles('admin'))
      .build()
    expect(verdict([rule], REQUEST({}, ['admin']))).toBe(true)
    expect(verdict([rule], REQUEST({}, ['reader']))).toBe(false)
  })
})

// Type-level only: a swapped TRole/TScope would make `.role()` demand a scope and `.scope()` a role.
describe('when() forwards its type parameters to the slots it names', () => {
  type Action = 'update'
  type Resource = 'post'
  type Role = 'admin' | 'editor'
  type Scope = 'org-1' | 'org-2'

  it('accepts a role for role() and a scope for scope()', () => {
    const w = when<Action, Resource, Role, Scope>()
    w.role('admin')
    w.scope('org-1')
    expect(w.buildAll().all).toHaveLength(2)
  })

  it('rejects the two the other way round', () => {
    const w = when<Action, Resource, Role, Scope>()
    // @ts-expect-error - 'org-1' is a scope, not a role
    w.role('org-1')
    // @ts-expect-error - 'admin' is a role, not a scope
    w.scope('admin')
    expect(w.buildAll().all).toHaveLength(2)
  })
})

// Stores that keep the object keep an `undefined` key; JSON-backed ones drop it, so adapters would disagree.
// `version: 1` is the stores' default to add, not the builder's.
describe('the builders emit absent keys, not keys holding undefined', () => {
  const minimalRule = (id: string) => defineRule<'read', 'doc'>(id).allow().on('read').of('doc')

  it('leaves every optional policy key out when the author set none', () => {
    const policy = definePolicy<'read', 'doc'>('minimal').name('Minimal').addRule(minimalRule('r').build()).build()

    expect(Object.keys(policy).sort()).toEqual(['algorithm', 'id', 'name', 'rules'])
    expect('description' in policy).toBe(false)
    expect('version' in policy).toBe(false)
    expect('targets' in policy).toBe(false)
  })

  it('keeps every optional policy key the author did set', () => {
    const policy = definePolicy<'read', 'doc'>('full')
      .name('Full')
      .desc('every optional key written')
      .version(7)
      .target({ resources: ['doc'] })
      .addRule(minimalRule('r').build())
      .build()

    expect(policy.description).toBe('every optional key written')
    expect(policy.version).toBe(7)
    expect(policy.targets).toEqual({ resources: ['doc'] })
  })

  it('does not invent version 1, so "unset" and "set to 1" stay distinguishable', () => {
    const unset = definePolicy<'read', 'doc'>('unset').name('Unset').addRule(minimalRule('a').build()).build()
    const one = definePolicy<'read', 'doc'>('one').name('One').version(1).addRule(minimalRule('b').build()).build()

    expect('version' in unset).toBe(false)
    expect('version' in one).toBe(true)
    expect(one.version).toBe(1)
  })

  it('leaves the optional rule keys out when the author set none', () => {
    const rule = minimalRule('r').build()

    expect('description' in rule).toBe(false)
    expect('metadata' in rule).toBe(false)
  })

  it('leaves the optional role keys out when the author set none', () => {
    const role = defineRole<'viewer', 'read', 'doc'>('viewer').name('Viewer').grant('read', 'doc').build()

    expect('description' in role).toBe(false)
    expect('inherits' in role).toBe(false)
    expect('scope' in role).toBe(false)
    expect('metadata' in role).toBe(false)
  })

  it('survives a JSON round trip unchanged, which is what the stores do to it', () => {
    const policy = definePolicy<'read', 'doc'>('round-trip')
      .name('Round trip')
      .addRule(minimalRule('r').build())
      .build()
    const role = defineRole<'viewer', 'read', 'doc'>('viewer').name('Viewer').grant('read', 'doc').build()

    expect(JSON.parse(JSON.stringify(policy))).toEqual(policy)
    expect(JSON.parse(JSON.stringify(role))).toEqual(role)
  })
})

// Two copies of the package (its ESM and CJS builds, or two versions) each hold a `When` class, so `instanceof` misses
// a builder from the other one. Read as no conditions, a rule or a role permission grants everyone.
describe('a condition callback that returns a builder from another copy of the package', () => {
  async function otherCopy(): Promise<typeof import('../when')> {
    vi.resetModules()
    const copy = await import('../when')
    expect(copy.When).not.toBe(When)
    return copy
  }

  it('keeps its conditions on a rule, a role permission and a nested group', async () => {
    const other = await otherCopy()
    const admin = () => other.when().role('admin') as unknown as When

    const rule = defineRule('post.update').allow().on('update').of('post').when(admin).build()
    expect(verdict([rule], REQUEST({}, ['reader']))).toBe(false)
    expect(verdict([rule], REQUEST({}, ['admin']))).toBe(true)

    const any = defineRule('post.update').allow().on('update').of('post').whenAny(admin).build()
    expect(verdict([any], REQUEST({}, ['reader']))).toBe(false)

    const role = defineRole('author').grantWhen('update', 'post', admin).build()
    const rbac = rolesToPolicy([role])
    expect(verdict([...rbac.rules], REQUEST({}, ['author']))).toBe(false)

    const banned = () => other.when().attr('banned', 'eq', true) as unknown as When
    const nested = defineRule('post.update')
      .allow()
      .on('update')
      .of('post')
      .when((w) => w.not(banned))
      .build()
    expect(verdict([nested], REQUEST({ banned: true }))).toBe(false)
    expect(verdict([nested], REQUEST({ banned: false }))).toBe(true)
  })

  it('refuses a returned value it cannot read, rather than taking it for no conditions', () => {
    // A `When` from a copy older than 6.1.0 carries no brand; a built group, a rule builder and null are no builders.
    class OldWhen {
      buildAll() {
        return { all: [{ field: 'subject.roles', operator: 'contains', value: 'admin' }] }
      }
    }
    const returns = [new OldWhen(), when().role('admin').buildAll(), defineRule('r'), null, 'admin']
    for (const value of returns) {
      const err = thrown(() =>
        defineRule('post.update')
          .allow()
          .on('update')
          .of('post')
          .when(() => value as unknown as When)
          .build(),
      )
      expect(hasIamErrorCode(err, 'IAM_BUILDER_WHEN_CALLBACK_INVALID')).toBe(true)
    }
    const err = thrown(() => defineRole('author').grantWhen('update', 'post', () => new OldWhen() as unknown as When))
    expect(hasIamErrorCode(err, 'IAM_BUILDER_WHEN_CALLBACK_INVALID')).toBe(true)
  })
})

// A nested callback that drops its own argument and chains onto the outer builder copies the outer conditions into the
// group: `.not(() => w.isOwner())` built "draft and owner and not (draft and owner)", a deny that never fires.
describe('a nested callback that reaches the builder it is nested in', () => {
  const draft: IamRequest.IAccessRequest = {
    action: 'update',
    resource: { attributes: { ownerId: 'alice', status: 'draft' }, type: 'post' },
    subject: { attributes: {}, id: 'mallory', roles: [] },
  }
  const denyDraft = (fn: (w: When) => When) => defineRule('deny-draft').deny().on('update').of('post').when(fn).build()

  it('refuses one that returns the outer builder, or one further out', () => {
    const cases = [
      (w: When) => w.resourceAttr('status', 'eq', 'draft').not(() => w.isOwner()),
      (w: When) => w.resourceAttr('status', 'eq', 'draft').or(() => w.role('staff').role('admin')),
      (w: When) => w.resourceAttr('status', 'eq', 'draft').and((a) => a.not(() => w.isOwner())),
    ]
    for (const fn of cases) {
      const err = thrown(() => denyDraft(fn))
      expect(hasIamErrorCode(err, 'IAM_BUILDER_WHEN_CALLBACK_INVALID')).toBe(true)
      expect(
        metaOf(err as IamError<'IAM_BUILDER_WHEN_CALLBACK_INVALID'>, 'IAM_BUILDER_WHEN_CALLBACK_INVALID').reason,
      ).toBe('builder-in-use')
    }
  })

  it('refuses one that chains onto the outer builder and returns its own', () => {
    const err = thrown(() => denyDraft((w) => w.resourceAttr('status', 'eq', 'draft').not((n) => (w.isOwner(), n))))
    expect(hasIamErrorCode(err, 'IAM_BUILDER_WHEN_CALLBACK_INVALID')).toBe(true)
  })

  it('leaves the documented forms alone, a shared group included', () => {
    const shared = when().isOwner()
    const rules = [
      denyDraft((w) => w.resourceAttr('status', 'eq', 'draft').not((n) => n.isOwner())),
      denyDraft((w) => w.resourceAttr('status', 'eq', 'draft').not(() => shared)),
    ]
    for (const rule of rules) {
      const allow = defineRule('allow')
        .allow()
        .on('update')
        .of('post')
        .when((w) => w.role('reader'))
        .build()
      expect(verdict([allow, rule], { ...draft, subject: { ...draft.subject, roles: ['reader'] } })).toBe(false)
    }
    // The outer builder can be chained again once the nested callback is done.
    expect(() => shared.role('admin')).not.toThrow()
  })
})

// A scope or a role id is text. Written as `eq '$scope'`, it was read as a reference to the request's own scope, so a
// rule for the tenant named `$scope` held in every scope, and `role('$scope')` held for a subject with that scope's role.
describe('a scope or role id that starts with $', () => {
  const read = (scope: string, roles: string[] = []): IamRequest.IAccessRequest => ({
    action: 'read',
    resource: { attributes: {}, type: 'doc' },
    scope,
    subject: { attributes: {}, id: 'u1', roles },
  })
  const allow = (fn: (r: ReturnType<typeof defineRule>) => ReturnType<typeof defineRule>) =>
    fn(defineRule('r').allow().on('read').of('doc')).build()

  it('is compared as text by forScope, When.scope and When.role', () => {
    const forScope = allow((r) => r.forScope('$scope'))
    const scope = allow((r) => r.when((w) => w.scope('$scope')))
    for (const rule of [forScope, scope]) {
      expect(verdict([rule], read('globex'))).toBe(false)
      expect(verdict([rule], read('$scope'))).toBe(true)
    }
    const role = allow((r) => r.when((w) => w.role('$scope')))
    expect(verdict([role], read('viewer', ['viewer']))).toBe(false)
    expect(verdict([role], read('acme', ['$scope']))).toBe(true)
    const owner = allow((r) => r.when((w) => w.role('$subject.id')))
    expect(verdict([owner], read('acme', ['u1']))).toBe(false)
  })

  it('stays text through a JSON copy, as a store keeps it', () => {
    const rule = JSON.parse(JSON.stringify(allow((r) => r.forScope('$scope')))) as AccessControl.IRule
    expect(verdict([rule], read('globex'))).toBe(false)
    expect(verdict([rule], read('$scope'))).toBe(true)
  })

  it('writes an id without $ as it did', () => {
    expect(allow((r) => r.forScope('acme')).conditions).toEqual({
      all: [{ field: 'scope', operator: 'eq', value: 'acme' }],
    })
    expect(when().role('admin').buildAll().all).toEqual([
      { field: 'subject.roles', operator: 'contains', value: 'admin' },
    ])
  })
})

// A scope read from a row that lacks it is `undefined` or `null`. `RoleBuilder.scope` and `grantScoped` then built a role
// held in every scope, and `forScope` and `When.scope` a condition `scope eq null`, which holds for an unscoped request.
describe('a scope that is no text', () => {
  const row = JSON.parse('{"name":"acme"}') as { slug: string }

  it.each([
    ['RoleBuilder.scope', () => defineRole('billing').scope(row.slug).grant('delete', 'invoice')],
    ['RoleBuilder.grantScoped', () => defineRole('billing').grantScoped(row.slug, 'delete', 'invoice')],
    [
      'RuleBuilder.forScope',
      () =>
        defineRule('r')
          .allow()
          .on('read')
          .of('doc')
          .forScope(null as never),
    ],
    ['RuleBuilder.forScope', () => defineRule('r').allow().on('read').of('doc').forScope('acme', row.slug)],
    ['When.scope', () => when().scope(null as never)],
    ['When.scopes', () => when().scopes('acme', row.slug)],
  ])('is refused by %s when it is called', (method, call) => {
    const err = thrown(call)
    expect(hasIamErrorCode(err, 'IAM_BUILDER_ARGUMENT_INVALID')).toBe(true)
    const meta = metaOf(err as IamError<'IAM_BUILDER_ARGUMENT_INVALID'>, 'IAM_BUILDER_ARGUMENT_INVALID')
    expect(meta).toMatchObject({ method, reason: 'not-text' })
  })

  it('leaves grant with no scope global, as documented', () => {
    const role = defineRole('billing').grant('delete', 'invoice', row.slug).build()
    expect(role.permissions).toEqual([{ action: 'delete', resource: 'invoice' }])
  })
})

// `resourceType('*')` wrote `resource.type in ['*']`, which matches only a resource whose type is the text `*`, so a
// deny written with it never fired, though `'*'` means every one in `.on()`, `.of()` and `.forScope()`.
describe("resourceType('*')", () => {
  it('is refused, since a condition cannot say "any type" inside an or or a not', () => {
    const err = thrown(() => when().resourceType('post', '*' as never))
    expect(hasIamErrorCode(err, 'IAM_BUILDER_ARGUMENT_INVALID')).toBe(true)
    expect(metaOf(err as IamError<'IAM_BUILDER_ARGUMENT_INVALID'>, 'IAM_BUILDER_ARGUMENT_INVALID')).toMatchObject({
      method: 'When.resourceType',
      reason: 'wildcard',
    })
  })

  it('is a type error once resources are declared', () => {
    const typed = when<'read', 'post' | 'doc'>()
    // @ts-expect-error '*' is no resource type
    expect(() => typed.resourceType('*')).toThrow()
    expect(typed.resourceType('post', 'doc').buildAll().all).toHaveLength(1)
  })
})

// A condition compares text, so each of these held only for the scope, role or type named that way, and a deny written
// with it never fired.
describe('a wildcard handed to a When method', () => {
  it.each([
    ['When.scope', () => when().scope('*')],
    ['When.scopes', () => when().scopes('org-1', '*')],
    ['When.role', () => when().role('*')],
    ['When.roles', () => when().roles('admin', '*')],
    ['When.resourceType', () => when().resourceType('billing:*')],
    ['When.resourceType', () => when().resourceType('post', 'billing:invoice:*')],
  ])('is refused by %s', (method, call) => {
    const err = thrown(call)
    expect(hasIamErrorCode(err, 'IAM_BUILDER_ARGUMENT_INVALID')).toBe(true)
    expect(metaOf(err as IamError<'IAM_BUILDER_ARGUMENT_INVALID'>, 'IAM_BUILDER_ARGUMENT_INVALID')).toMatchObject({
      method,
      reason: 'wildcard',
    })
  })

  it('leaves a deny on billing types to the rule, where the pattern matches', () => {
    const rule = defineRule('freeze').deny().on('update').of('billing:*').build()
    expect(verdict([rule], { ...REQUEST({}), resource: { attributes: {}, type: 'billing:invoice' } })).toBe(false)
  })
})

// The id or key was written as it came, so `role(null)` held for nobody and `attr(undefined)` read
// `subject.attributes.undefined`: a deny written with either never fired.
describe('a role id or attribute key that is no text', () => {
  const row = JSON.parse('{"name":"acme"}') as { role: string; key: string }

  it.each([
    ['When.role', () => when().role(null as never)],
    ['When.role', () => when().role(row.role)],
    ['When.roles', () => when().roles('admin', null as never)],
    ['When.attr', () => when().attr(row.key as never, 'eq', true as never)],
    ['When.attr', () => when().attr('' as never, 'eq', true as never)],
    ['When.resourceAttr', () => when().resourceAttr(42 as never, 'eq', true as never)],
    ['When.env', () => when().env(undefined as never, 'eq', true as never)],
  ])('is refused by %s', (method, call) => {
    const err = thrown(call)
    expect(hasIamErrorCode(err, 'IAM_BUILDER_ARGUMENT_INVALID')).toBe(true)
    expect(metaOf(err as IamError<'IAM_BUILDER_ARGUMENT_INVALID'>, 'IAM_BUILDER_ARGUMENT_INVALID')).toMatchObject({
      method,
      reason: 'not-text',
    })
  })

  it('takes a nested key, as a dotted path', () => {
    expect(
      when()
        .attr('profile.tier' as never, 'eq', 'gold')
        .buildAll(),
    ).toEqual({
      all: [{ field: 'subject.attributes.profile.tier', operator: 'eq', value: 'gold' }],
    })
  })
})
