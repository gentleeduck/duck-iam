import { describe, expect, it } from 'vitest'
import { hasIamErrorCode, type IamError } from '../../errors'
import { definePolicy, defineRule, RuleBuilder } from '..'

function throwsCode(fn: () => unknown, code: IamError.Code): boolean {
  try {
    fn()
    return false
  } catch (err) {
    return hasIamErrorCode(err, code)
  }
}

// An untouched RuleBuilder is allow `*` on `*` unconditionally, so `build()` refuses it. `BROAD_ALLOW` is only a
// warning, so a deliberate `.allow()` broad grant still builds.
describe('RuleBuilder refuses an untouched builder', () => {
  it('a bare build() throws instead of returning allow-everything', () => {
    expect(throwsCode(() => new RuleBuilder('r1').build(), 'IAM_BUILDER_RULE_UNCONFIGURED')).toBe(true)
  })

  it('defineRule(id).build() throws for the same reason', () => {
    expect(throwsCode(() => defineRule('r1').build(), 'IAM_BUILDER_RULE_UNCONFIGURED')).toBe(true)
  })

  it('a rule() callback that configures nothing fails the policy build', () => {
    expect(
      throwsCode(
        () =>
          definePolicy('p1')
            .rule('r1', (r) => r)
            .build(),
        'IAM_BUILDER_RULE_UNCONFIGURED',
      ),
    ).toBe(true)
  })

  it('a rule() callback that drops its return still fails', () => {
    // The callback mutates nothing and returns a *different* untouched builder.
    expect(
      throwsCode(
        () =>
          definePolicy('p1')
            .rule('r1', () => new RuleBuilder('other'))
            .build(),
        'IAM_BUILDER_RULE_UNCONFIGURED',
      ),
    ).toBe(true)
  })

  it('description/priority/metadata alone do not count as configuring the grant', () => {
    // None of these narrow the grant, so the rule is still an unconditional allow * *.
    expect(
      throwsCode(
        () => defineRule('r1').desc('todo').priority(5).meta({ owner: 'team' }).build(),
        'IAM_BUILDER_RULE_UNCONFIGURED',
      ),
    ).toBe(true)
  })

  it('an explicit broad grant is still allowed - this is the opt-in', () => {
    const rule = defineRule('r1').allow().build()
    expect(rule.effect).toBe('allow')
    expect(rule.actions).toEqual(['*'])
    expect(rule.resources).toEqual(['*'])
    expect(rule.conditions).toEqual({ all: [] })
  })

  it('an explicit deny with no narrowing is allowed - fail-closed direction', () => {
    expect(defineRule('r1').deny().build().effect).toBe('deny')
  })

  it('each grant-shaping method on its own is enough to permit build()', () => {
    expect(() => defineRule('a').allow().build()).not.toThrow()
    expect(() => defineRule('b').deny().build()).not.toThrow()
    expect(() => defineRule('c').on('read').build()).not.toThrow()
    expect(() => defineRule('d').of('post').build()).not.toThrow()
    expect(() => defineRule('e').forScope('org-1').build()).not.toThrow()
    // `'*'` narrows nothing but is still an explicit statement, not silence.
    expect(() => defineRule('e2').forScope('*').build()).not.toThrow()
    expect(() =>
      defineRule('f')
        .when((w) => w.eq('action', 'read'))
        .build(),
    ).not.toThrow()
  })

  it('an ordinary narrowed rule is unaffected', () => {
    const rule = defineRule('r1').allow().on('read').of('post').build()
    expect(rule.actions).toEqual(['read'])
    expect(rule.resources).toEqual(['post'])
  })
})

// An empty `forScope` or `when` would still build allow-everything, so both are refused. An empty `whenAny`
// is allowed: `{all: []}` matches every request, `{any: []}` matches none.
describe('the refusal gates on what the rule became, not on which methods were called', () => {
  it('forScope() with no scopes throws rather than building a global rule', () => {
    expect(throwsCode(() => defineRule('r1').forScope().build(), 'IAM_BUILDER_RULE_SCOPE_EMPTY')).toBe(true)
  })

  it('forScope(...[]) - the runtime-empty spread - throws for the same reason', () => {
    // The realistic shape: a tenant restriction whose list came back empty.
    const tenantIds: string[] = []
    expect(
      throwsCode(
        () =>
          defineRule('r1')
            .forScope(...tenantIds)
            .build(),
        'IAM_BUILDER_RULE_SCOPE_EMPTY',
      ),
    ).toBe(true)
  })

  it('an empty forScope is refused even when the grant was otherwise configured', () => {
    // `_grantShapeSet` is already true here, so only forScope's own check can catch this.
    const tenantIds: string[] = []
    expect(
      throwsCode(
        () =>
          defineRule('r1')
            .allow()
            .on('read')
            .of('post')
            .forScope(...tenantIds)
            .build(),
        'IAM_BUILDER_RULE_SCOPE_EMPTY',
      ),
    ).toBe(true)
  })

  it('when() whose callback adds nothing does not count as configuring the grant', () => {
    // Produces `{all: []}`, which matches every request - a silent broad grant.
    expect(
      throwsCode(
        () =>
          defineRule('r1')
            .when((w) => w)
            .build(),
        'IAM_BUILDER_RULE_UNCONFIGURED',
      ),
    ).toBe(true)
  })

  it('whenAny() whose callback adds nothing is allowed - it fails closed', () => {
    // `{any: []}` matches nothing, so the rule can never grant.
    const rule = defineRule('r1')
      .whenAny((w) => w)
      .build()
    expect(rule.conditions).toEqual({ any: [] })
  })

  it('a when() that does add a condition still counts', () => {
    expect(() =>
      defineRule('r1')
        .when((w) => w.eq('action', 'read'))
        .build(),
    ).not.toThrow()
  })

  it('forScope("*") is still explicit, not silence', () => {
    expect(() => defineRule('r1').forScope('*').build()).not.toThrow()
  })
})

// A group that holds only empty groups adds no condition either: `{ all: [{ all: [] }] }` holds for every request. A
// claims list that came out empty one level down let allow `*` on `*` through the refusal above.
describe('RuleBuilder refuses a rule whose conditions all hold for everyone', () => {
  const empty = <W>(w: W) => w

  it.each([
    ['when(w => w.and(a => a))', () => defineRule('r').when((w) => w.and(empty))],
    ['when(w => w.not(n => n))', () => defineRule('r').when((w) => w.not(empty))],
    [
      'when(w => w.and(a => a.not(n => n.or(o => o))))',
      () => defineRule('r').when((w) => w.and((a) => a.not((n) => n.or(empty)))),
    ],
    ['whenAny(w => w.and(a => a))', () => defineRule('r').whenAny((w) => w.and(empty))],
  ])('%s', (_, rule) => {
    expect(throwsCode(() => rule().build(), 'IAM_BUILDER_RULE_UNCONFIGURED')).toBe(true)
  })

  // `nin []` holds for every request and `in []` for none, as the engine's dead-rule report reads them.
  it.each([
    ["when(w => w.check(f, 'nin', []))", () => defineRule('r').when((w) => w.check('subject.attributes.x', 'nin', []))],
    [
      'when(w => w.not(n => n.in(f, [])))',
      () => defineRule('r').when((w) => w.not((n) => n.in('subject.attributes.x', []))),
    ],
    [
      "when(w => w.or(o => o.check(f, 'nin', [])))",
      () => defineRule('r').when((w) => w.or((o) => o.check('subject.attributes.x', 'nin', []).role('admin'))),
    ],
    [
      "whenAny(w => w.check(f, 'nin', []))",
      () => defineRule('r').whenAny((w) => w.check('subject.attributes.x', 'nin', [])),
    ],
  ])('%s, a condition that holds for everyone', (_, rule) => {
    expect(throwsCode(() => rule().build(), 'IAM_BUILDER_RULE_UNCONFIGURED')).toBe(true)
  })

  it('still builds a condition that holds for nobody, which fails closed', () => {
    expect(() =>
      defineRule('r')
        .when((w) => w.in('subject.attributes.x', []))
        .build(),
    ).not.toThrow()
    expect(() =>
      defineRule('r')
        .when((w) => w.not((n) => n.check('subject.attributes.x', 'nin', [])))
        .build(),
    ).not.toThrow()
  })

  it('still builds a group that holds for nobody, which fails closed', () => {
    expect(
      defineRule('r')
        .when((w) => w.or(empty))
        .build().conditions,
    ).toEqual({ all: [{ any: [] }] })
    expect(
      defineRule('r')
        .whenAny((w) => w)
        .build().conditions,
    ).toEqual({ any: [] })
  })

  it('still builds an empty nested group beside a real condition or an explicit shape', () => {
    expect(() =>
      defineRule('r')
        .when((w) => w.and(empty).role('admin'))
        .build(),
    ).not.toThrow()
    expect(() =>
      defineRule('r')
        .allow()
        .when((w) => w.and(empty))
        .build(),
    ).not.toThrow()
  })
})
