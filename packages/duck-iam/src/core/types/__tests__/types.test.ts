import { describe, expect, it } from 'vitest'
import type { When } from '../../builder/when'
import type { AccessControl, DotPath, IamClient } from '..'
import { iamCreateEvalCaches } from '../caches'

// Compile-time assertions: `bun run check-types` fails on these, not vitest (there is no `--typecheck` step).
type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false
type Expect<T extends true> = T
type Extends<A, B> = A extends B ? true : false

// DotPath.DotPaths
type _DotPathsNested = Expect<Equal<DotPath.DotPaths<{ a: { b: string }; c: number }>, 'a' | 'a.b' | 'c'>>
type _DotPathsArrayIsLeaf = Expect<Equal<DotPath.DotPaths<{ roles: string[] }>, 'roles'>>
type _DotPathsSkipsFunctions = Expect<Equal<DotPath.DotPaths<{ fn: () => void; a: string }>, 'a'>>
type _DotPathsBailsOnIndexSignature = Expect<Equal<DotPath.DotPaths<Record<string, string>>, never>>

// DotPath.PathValue
type _PathValueDeep = Expect<
  Equal<
    DotPath.PathValue<{ subject: { attributes: { status: 'active' | 'banned' } } }, 'subject.attributes.status'>,
    'active' | 'banned'
  >
>
type _PathValueMiss = Expect<Equal<DotPath.PathValue<{ a: { b: string } }, 'a.nope'>, never>>

// DotPath.FlexibleDotPaths - closed contexts stay narrow, open bags accept any string.
type _FlexibleClosed = Expect<Equal<DotPath.FlexibleDotPaths<{ a: { b: string } }>, 'a' | 'a.b'>>
type _FlexibleClosedRejects = Expect<Equal<Extends<'nope', DotPath.FlexibleDotPaths<{ a: string }>>, false>>
type _FlexibleOpenAccepts = Expect<
  Extends<'anything.at.all', DotPath.FlexibleDotPaths<{ subject: { attributes: DotPath.IAnyAttributes } }>>
>

// DotPath.DollarPaths
type _DollarPaths = Expect<Equal<DotPath.DollarPaths<{ a: string; b: { c: number } }>, '$a' | '$b' | '$b.c'>>

// Attribute-bag path extractors (AttrPaths / IsPlainObject leaf rules).
type _SubjectAttrs = Expect<
  Equal<DotPath.SubjectAttrs<{ subject: { attributes: { profile: { tier: string } } } }>, 'profile' | 'profile.tier'>
>
type _ResourceAttrsNested = Expect<
  Equal<
    DotPath.ResourceAttrs<{ resource: { attributes: { owner: { id: string }; name: string } } }>,
    'owner' | 'owner.id' | 'name'
  >
>
type _EnvAttrsOpenBagWidensToString = Expect<Equal<DotPath.EnvAttrs<{ environment: DotPath.IAnyAttributes }>, string>>
type _AttrValue = Expect<
  Equal<DotPath.AttrValue<{ profile: { tier: 'gold' | 'silver' } }, 'profile.tier'>, 'gold' | 'silver'>
>

// Attribute bags written as interfaces, which have no implicit index signature, type their keys as type literals do.
interface IProfile {
  tier: 'gold' | 'silver'
}
interface ISubjectBag {
  orgId: string
  profile: IProfile
}
interface IPostBag {
  status: 'draft' | 'live'
}
interface IEnvBag {
  hour: number
}
interface IInterfaceCtx {
  subject: { id: string; attributes: ISubjectBag }
  resource: { type: string; attributes: IPostBag }
  environment: IEnvBag
}
type _InterfaceSubjectAttrs = Expect<Equal<DotPath.SubjectAttrs<IInterfaceCtx>, 'orgId' | 'profile' | 'profile.tier'>>
type _InterfaceResourceAttrs = Expect<Equal<DotPath.ResourceAttrs<IInterfaceCtx>, 'status'>>
type _InterfaceEnvAttrs = Expect<Equal<DotPath.EnvAttrs<IInterfaceCtx>, 'hour'>>
type _InterfaceAttrValue = Expect<Equal<DotPath.AttrValue<ISubjectBag, 'profile.tier'>, 'gold' | 'silver'>>
type _InterfacePerResource = Expect<
  Equal<DotPath.ResolvedResourceAttrPaths<{ resourceAttributes: { post: IPostBag } }, 'post'>, 'status'>
>
// A context with no bag still offers no key.
type _NoBagNoKeys = Expect<Equal<DotPath.SubjectAttrs<{ subject: { id: string } }>, never>>
type _NoEnvNoKeys = Expect<Equal<DotPath.EnvAttrs<{ subject: { id: string } }>, never>>
function _interfaceContextBuilder(w: When<string, string, string, string, IInterfaceCtx>): void {
  w.attr('profile.tier', 'eq', 'gold').resourceAttr('status', 'eq', 'draft').env('hour', 'gte', 9)
  // @ts-expect-error - an unknown key is still refused
  w.attr('tierr', 'eq', 'gold')
  // @ts-expect-error - a wrong-typed operand is refused
  w.env('hour', 'gte', true)
}
void _interfaceContextBuilder

// Per-resource narrowing: `'*'` merges every declared resource's attributes.
type ResCtx = { resourceAttributes: { post: { ownerId: string }; comment: { flagged: boolean } } }
type _ResolvedNarrow = Expect<Equal<DotPath.ResolvedResourceAttrPaths<ResCtx, 'post'>, 'ownerId'>>
type _ResolvedWildcard = Expect<Equal<DotPath.ResolvedResourceAttrPaths<ResCtx, '*'>, 'ownerId' | 'flagged'>>

// A `resourceAttributes` map types `resourceAttr()`. No request has a `resourceAttributes` root, so context-wide
// paths offer its keys under `resource.attributes`, where the engine reads them, and never the phantom root.
type MapCtx = {
  subject: { id: string; attributes: { tier: 'free' | 'pro' } }
  resourceAttributes: { post: { ownerId: string; status: 'draft' | 'published' }; invoice: { amount: number } }
}
type _MapNoPhantomPath = Expect<
  Equal<Extends<'resourceAttributes.post.status', DotPath.FlexibleDotPaths<MapCtx>>, false>
>
type _MapNoPhantomRef = Expect<Equal<Extends<'$resourceAttributes.post.ownerId', DotPath.DollarPaths<MapCtx>>, false>>
type _MapRequestPaths = Expect<
  Extends<
    'resource.attributes.status' | 'resource.attributes.amount' | 'subject.attributes.tier',
    DotPath.FlexibleDotPaths<MapCtx>
  >
>
type _MapRequestRef = Expect<Extends<'$resource.attributes.ownerId', DotPath.DollarPaths<MapCtx>>>
type _MapRequestValue = Expect<
  Equal<
    Extract<DotPath.FieldValue<MapCtx, 'resource.attributes.status'>, 'draft' | 'published' | number>,
    'draft' | 'published'
  >
>
// A declared `resource` keeps its own keys, and a key in both gets either value type.
type DeclaredResourceCtx = {
  resource: { type: 'post'; attributes: { title: string; status: 'archived' } }
  resourceAttributes: { post: { status: 'draft' } }
}
type _DeclaredKeepsKeys = Expect<
  Extends<'resource.type' | 'resource.attributes.title', DotPath.FlexibleDotPaths<DeclaredResourceCtx>>
>
type _DeclaredMergesValue = Expect<
  Equal<
    Extract<DotPath.FieldValue<DeclaredResourceCtx, 'resource.attributes.status'>, 'draft' | 'archived'>,
    'draft' | 'archived'
  >
>
function _resourceAttributesBuilder(w: When<string, string, string, string, MapCtx>): void {
  w.check('resource.attributes.status', 'eq', 'published').check('resource.attributes.ownerId', 'eq', '$subject.id')
  // @ts-expect-error - no request carries a `resourceAttributes` root, so a deny on it would never fire
  w.check('resourceAttributes.post.status', 'eq', 'published')
  // @ts-expect-error - a number is not one of the declared statuses
  w.check('resource.attributes.status', 'eq', 5)
}
void _resourceAttributesBuilder

// AccessControl.IConditionGroup holds exactly one of `all`, `any` and `none`, as the engine reads it.
type Items = readonly AccessControl.ICondition[]
type _GroupOneKey = Expect<Extends<{ readonly none: Items }, AccessControl.IConditionGroup>>
type _GroupRejectsAllAndNone = Expect<
  Equal<Extends<{ readonly all: Items; readonly none: Items }, AccessControl.IConditionGroup>, false>
>
type _GroupRejectsAnyAndNone = Expect<
  Equal<Extends<{ readonly any: Items; readonly none: Items }, AccessControl.IConditionGroup>, false>
>
type _GroupRejectsAllThree = Expect<
  Equal<
    Extends<{ readonly all: Items; readonly any: Items; readonly none: Items }, AccessControl.IConditionGroup>,
    false
  >
>
// What the `When` builder's `buildAll()` returns is still a group.
type _GroupTakesBuilderOutput = Expect<
  Extends<
    { readonly all: ReadonlyArray<AccessControl.ICondition | AccessControl.IConditionGroup> },
    AccessControl.IConditionGroup
  >
>
const ownerRule: AccessControl.IRule = {
  actions: ['edit'],
  // @ts-expect-error - "owners, except drafts" in one group: the engine refuses it, so the type does too.
  conditions: { all: [{ field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' }], none: [] },
  effect: 'allow',
  id: 'edit-own',
  priority: 1,
  resources: ['doc'],
}
void ownerRule

// AccessControl mode-conditional returns.
type _ModeResultProd = Expect<Equal<AccessControl.ModeResult<'production'>, boolean>>
type _ModeResultDev = Expect<Equal<AccessControl.ModeResult<'development'>, AccessControl.IDecision>>
type _ModePermMapProd = Expect<Equal<AccessControl.ModePermissionMap<'production'>, Record<string, boolean>>>

// IamClient.PermissionKey shapes.
type ReadPostKey = IamClient.PermissionKey<'read', 'post', 'org'>
type _KeyPlain = Expect<Extends<'read:post', ReadPostKey>>
type _KeyWithResourceId = Expect<Extends<'read:post:p-1', ReadPostKey>>
type _KeyScoped = Expect<Extends<'@org:read:post', ReadPostKey>>
type _KeyScopedWithResourceId = Expect<Extends<'@org:read:post:p-1', ReadPostKey>>
type _KeyRejectsUnknownAction = Expect<Equal<Extends<'delete:post', ReadPostKey>, false>>
// An unmarked scope is ambiguous with a resource id, so the type must reject it.
type _KeyRejectsUnmarkedScope = Expect<Equal<Extends<'org:read:post', ReadPostKey>, false>>

// PartialPermissionMap is what `engine.permissions()` actually returns.
type _PartialAllowsEmpty = Expect<Extends<Record<string, never>, IamClient.PartialPermissionMap<'read', 'post', 'org'>>>

describe('iamCreateEvalCaches()', () => {
  it('returns empty regex and path maps', () => {
    const caches = iamCreateEvalCaches()
    expect(caches.regex).toBeInstanceOf(Map)
    expect(caches.path).toBeInstanceOf(Map)
    expect(caches.regex.size).toBe(0)
    expect(caches.path.size).toBe(0)
  })

  it('returns a distinct pair of maps per call', () => {
    const a = iamCreateEvalCaches()
    const b = iamCreateEvalCaches()
    expect(a.regex).not.toBe(b.regex)
    expect(a.path).not.toBe(b.path)
    expect(a.regex).not.toBe(a.path)
  })

  it('does not leak entries between instances', () => {
    const a = iamCreateEvalCaches()
    a.regex.set('^x$', /^x$/)
    a.path.set('subject.id', ['subject', 'id'])
    const b = iamCreateEvalCaches()
    expect(b.regex.size).toBe(0)
    expect(b.path.size).toBe(0)
  })

  it('matches the shape the evaluators accept as `caches`', () => {
    const caches: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> } = iamCreateEvalCaches()
    expect(Object.keys(caches).sort()).toEqual(['path', 'regex'])
  })
})
