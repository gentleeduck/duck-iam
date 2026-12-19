/**
 * Benchmark: @gentleduck/iam vs every JS authorization library
 *
 * Libraries tested (6 total):
 *   1. @gentleduck/iam  - policy engine (ABAC+RBAC)
 *   2. @casl/ability     - ability-based (ABAC)
 *   3. casbin            - model-file (PERM DSL)
 *   4. accesscontrol     - fluent grants (RBAC)
 *   5. @rbac/rbac        - hierarchical RBAC
 *   6. easy-rbac         - simple hierarchical RBAC
 *
 * METHODOLOGY:
 * - Each library solves the SAME authorization problem
 * - CASL condition checks use subject() to actually evaluate conditions
 * - Libraries without ABAC are excluded from condition scenarios
 * - A sample is N=100 checks: at 3, the cost of taking it was up to 40% of the fastest ones
 * - Like the others, this package is timed as built: Vitest turns every import inside `src` into a getter call.
 *   `bun run bench` builds it first
 */

import { AbilityBuilder, createMongoAbility, subject } from '@casl/ability'
import {
  type AccessControl as DuckAccessControl,
  iamEvaluate as evaluate,
  iamEvaluateFast as evaluateFast,
  iamEvaluatePolicy as evaluatePolicy,
  iamEvaluatePolicyFast as evaluatePolicyFast,
  IamEngine,
  type IamRequest,
} from '@gentleduck/iam'
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import RBAC from '@rbac/rbac'
import { AccessControl } from 'accesscontrol'
import { newEnforcer, newModel, StringAdapter } from 'casbin'
import EasyRBAC from 'easy-rbac'
import { test } from 'vitest'

const simplePolicy: DuckAccessControl.IPolicy = {
  id: 'simple',
  name: 'simple',
  algorithm: 'deny-overrides',
  rules: [
    { id: 'allow-read', effect: 'allow', actions: ['read'], resources: ['post'], conditions: { all: [] }, priority: 0 },
    {
      id: 'allow-write-admin',
      effect: 'allow',
      actions: ['write', 'delete'],
      resources: ['post'],
      conditions: { all: [{ field: 'subject.attributes.role', operator: 'eq', value: 'admin' }] },
      priority: 0,
    },
  ],
}

const conditionPolicy: DuckAccessControl.IPolicy = {
  id: 'condition',
  name: 'condition',
  algorithm: 'deny-overrides',
  rules: [
    {
      id: 'owner-edit',
      effect: 'allow',
      actions: ['update'],
      resources: ['post'],
      conditions: {
        all: [
          { field: 'subject.id', operator: 'eq', value: '$resource.attributes.ownerId' },
          { field: 'resource.attributes.status', operator: 'in', value: ['draft', 'review'] },
        ],
      },
      priority: 0,
    },
  ],
}

const policyWithTargets: DuckAccessControl.IPolicy = {
  id: 'targeted',
  name: 'targeted',
  algorithm: 'deny-overrides',
  targets: { actions: ['read'], resources: ['post'] },
  rules: [
    { id: 'allow-read', effect: 'allow', actions: ['read'], resources: ['post'], conditions: { all: [] }, priority: 0 },
  ],
}

const simpleRequest: IamRequest.IAccessRequest = {
  subject: { id: 'user-1', roles: ['viewer'], attributes: {} },
  action: 'read',
  resource: { type: 'post', attributes: {} },
}

const conditionRequest: IamRequest.IAccessRequest = {
  subject: { id: 'user-1', roles: ['editor'], attributes: { role: 'editor' } },
  action: 'update',
  resource: { type: 'post', id: 'post-1', attributes: { ownerId: 'user-1', status: 'draft' } },
}

const adminRequest: IamRequest.IAccessRequest = {
  subject: { id: 'admin-1', roles: ['admin'], attributes: { role: 'admin' } },
  action: 'delete',
  resource: { type: 'post', attributes: { role: 'admin' } },
}

const adapter = new IamMemoryAdapter({
  policies: [simplePolicy, conditionPolicy],
  roles: [
    { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
    { id: 'editor', name: 'Editor', inherits: ['viewer'], permissions: [{ action: 'update', resource: 'post' }] },
    {
      id: 'admin',
      name: 'Admin',
      inherits: ['editor'],
      permissions: [
        { action: 'write', resource: 'post' },
        { action: 'delete', resource: 'post' },
        { action: 'create', resource: 'post' },
      ],
    },
  ],
  assignments: { 'user-1': ['viewer'], 'editor-1': ['editor'], 'admin-1': ['admin'] },
  attributes: { 'user-1': { role: 'viewer' }, 'editor-1': { role: 'editor' }, 'admin-1': { role: 'admin' } },
})
// Both modes, each named, so neither row can quietly measure the other: production answers from the compiled table,
// and development runs the interpreter as well.
const engineDev = new IamEngine({ adapter, defaultEffect: 'deny', mode: 'development' })
const engineProd = new IamEngine({ adapter, defaultEffect: 'deny', mode: 'production' })
await engineDev.can('user-1', 'read', { type: 'post', attributes: {} })
await engineDev.can('admin-1', 'delete', { type: 'post', attributes: {} })
await engineProd.can('user-1', 'read', { type: 'post', attributes: {} })
await engineProd.can('admin-1', 'delete', { type: 'post', attributes: {} })

function buildCaslAbility() {
  const { can, build } = new AbilityBuilder(createMongoAbility)
  can('read', 'Post')
  can(['write', 'delete'], 'Post', { role: 'admin' })
  can('update', 'Post', { ownerId: 'user-1', status: { $in: ['draft', 'review'] } })
  return build()
}
const caslAbility = buildCaslAbility()
const caslPostForCondition = subject('Post', { ownerId: 'user-1', status: 'draft' })
const caslPostForAdmin = subject('Post', { role: 'admin' })

const casbinModel = newModel()
casbinModel.addDef('r', 'r', 'sub, obj, act')
casbinModel.addDef('p', 'p', 'sub, obj, act')
casbinModel.addDef('g', 'g', '_, _')
casbinModel.addDef('e', 'e', 'some(where (p.eft == allow))')
casbinModel.addDef('m', 'm', 'g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act')
const casbinPolicy = new StringAdapter(
  'p, viewer, post, read\np, editor, post, update\np, admin, post, delete\np, admin, post, write\ng, editor, viewer\ng, admin, editor',
)
const casbinEnforcer = await newEnforcer(casbinModel, casbinPolicy)

const ac = new AccessControl()
ac.grant('viewer').readAny('post')
ac.grant('editor').extend('viewer').updateOwn('post')
ac.grant('admin').extend('editor').deleteAny('post').createAny('post')

const rbacRbac = RBAC({ enableLogger: false })({
  viewer: { can: ['post:read'] },
  editor: { can: ['post:read', 'post:update'], inherits: ['viewer'] },
  admin: { can: ['post:read', 'post:update', 'post:delete', 'post:write'], inherits: ['editor'] },
})

const easyRbac = new EasyRBAC({
  viewer: { can: ['post:read'] },
  editor: { can: ['post:read', 'post:update'], inherits: ['viewer'] },
  admin: { can: ['post:read', 'post:update', 'post:delete', 'post:write'], inherits: ['editor'] },
})

const N = 100

// Keep this group first: after the others, `engine.can()` reads twice as slow as it does on its own.
test('Engine.can() - cached, full stack (adapter + hooks + engine)', async ({ bench }) => {
  await bench.compare(
    bench('@gentleduck/iam - engine.can() [mode: production]', async () => {
      for (let i = 0; i < N; i++) await engineProd.can('user-1', 'read', { type: 'post', attributes: {} })
    }),
    bench('@gentleduck/iam - engine.can() [mode: development]', async () => {
      for (let i = 0; i < N; i++) await engineDev.can('user-1', 'read', { type: 'post', attributes: {} })
    }),
    bench('@casl/ability', () => {
      for (let i = 0; i < N; i++) caslAbility.can('read', 'Post')
    }),
  )
})

test('Simple RBAC: can viewer read post?', async ({ bench }) => {
  await bench.compare(
    bench('@gentleduck/iam - evaluateFast() [fast-path fn, not engine.can()]', () => {
      for (let i = 0; i < N; i++) evaluateFast([simplePolicy], simpleRequest)
    }),
    bench('@gentleduck/iam - evaluatePolicyFast() [fast-path fn, not engine.can()]', () => {
      for (let i = 0; i < N; i++) evaluatePolicyFast(simplePolicy, simpleRequest)
    }),
    bench('@gentleduck/iam - evaluate() [DEV]', () => {
      for (let i = 0; i < N; i++) evaluate([simplePolicy], simpleRequest)
    }),
    bench('@gentleduck/iam - evaluatePolicy() [DEV]', () => {
      for (let i = 0; i < N; i++) evaluatePolicy(simplePolicy, simpleRequest)
    }),
    bench('@casl/ability', () => {
      for (let i = 0; i < N; i++) caslAbility.can('read', 'Post')
    }),
    bench('casbin', async () => {
      for (let i = 0; i < N; i++) await casbinEnforcer.enforce('viewer', 'post', 'read')
    }),
    bench('accesscontrol', () => {
      for (let i = 0; i < N; i++) ac.can('viewer').readAny('post')
    }),
    bench('@rbac/rbac', async () => {
      for (let i = 0; i < N; i++) await rbacRbac.can('viewer', 'post:read')
    }),
    bench('easy-rbac', async () => {
      for (let i = 0; i < N; i++) await easyRbac.can('viewer', 'post:read')
    }),
  )
})

test('ABAC condition: can owner update own draft?', async ({ bench }) => {
  await bench.compare(
    bench('@gentleduck/iam - evaluateFast() [fast-path fn, not engine.can()]', () => {
      for (let i = 0; i < N; i++) evaluateFast([conditionPolicy], conditionRequest)
    }),
    bench('@gentleduck/iam - evaluate() [DEV]', () => {
      for (let i = 0; i < N; i++) evaluate([conditionPolicy], conditionRequest)
    }),
    bench('@casl/ability - subject()', () => {
      for (let i = 0; i < N; i++) caslAbility.can('update', caslPostForCondition)
    }),
  )

  // accesscontrol, casbin RBAC model, @rbac/rbac, easy-rbac: no ABAC conditions
})

test('Role + condition: can admin delete post?', async ({ bench }) => {
  await bench.compare(
    bench('@gentleduck/iam', () => {
      for (let i = 0; i < N; i++) evaluate([simplePolicy], adminRequest)
    }),
    bench('@casl/ability - subject()', () => {
      for (let i = 0; i < N; i++) caslAbility.can('delete', caslPostForAdmin)
    }),
    bench('casbin', async () => {
      for (let i = 0; i < N; i++) await casbinEnforcer.enforce('admin', 'post', 'delete')
    }),
    bench('accesscontrol', () => {
      for (let i = 0; i < N; i++) ac.can('admin').deleteAny('post')
    }),
    bench('@rbac/rbac', async () => {
      for (let i = 0; i < N; i++) await rbacRbac.can('admin', 'post:delete')
    }),
    bench('easy-rbac', async () => {
      for (let i = 0; i < N; i++) await easyRbac.can('admin', 'post:delete')
    }),
  )
})

test('Deny path: viewer cannot delete', async ({ bench }) => {
  const denyRequest: IamRequest.IAccessRequest = { ...simpleRequest, action: 'delete' }

  await bench.compare(
    bench('@gentleduck/iam', () => {
      for (let i = 0; i < N; i++) evaluate([simplePolicy], denyRequest)
    }),
    bench('@casl/ability', () => {
      for (let i = 0; i < N; i++) caslAbility.can('delete', subject('Post', {}))
    }),
    bench('casbin', async () => {
      for (let i = 0; i < N; i++) await casbinEnforcer.enforce('viewer', 'post', 'delete')
    }),
    bench('@rbac/rbac', async () => {
      for (let i = 0; i < N; i++) await rbacRbac.can('viewer', 'post:delete')
    }),
    bench('easy-rbac', async () => {
      for (let i = 0; i < N; i++) await easyRbac.can('viewer', 'post:delete').catch(() => false)
    }),
  )
})

test('Target optimization (duck-iam only)', async ({ bench }) => {
  await bench.compare(
    bench('target match - evaluates rules', () => {
      for (let i = 0; i < N; i++) evaluatePolicy(policyWithTargets, simpleRequest)
    }),
    bench('target skip - skips entire policy', () => {
      for (let i = 0; i < N; i++) evaluatePolicy(policyWithTargets, adminRequest)
    }),
  )
})

test('Batch: 20 permission checks', async ({ bench }) => {
  const actions = ['read', 'write', 'update', 'delete'] as const
  const checks = Array.from({ length: 20 }, (_, i) => actions[i % 4] as (typeof actions)[number])
  // Pre-allocate request objects to avoid spread overhead unfairly penalizing duck-iam
  const batchRequests = checks.map((action) => ({
    ...simpleRequest,
    action,
  }))

  await bench.compare(
    bench('@gentleduck/iam - evaluateFast() x20 [fast-path fn, not engine.can()]', () => {
      for (const req of batchRequests) evaluateFast([simplePolicy], req)
    }),
    bench('@gentleduck/iam - evaluate() x20 [DEV]', () => {
      for (const req of batchRequests) evaluate([simplePolicy], req)
    }),
    bench('@casl/ability x20', () => {
      for (const action of checks) caslAbility.can(action, 'Post')
    }),
    bench('casbin x20', async () => {
      for (const action of checks) await casbinEnforcer.enforce('viewer', 'post', action)
    }),
    bench('accesscontrol x20', () => {
      for (const action of checks) {
        if (action === 'read') ac.can('viewer').readAny('post')
        else if (action === 'update') ac.can('editor').updateOwn('post')
        else if (action === 'delete') ac.can('admin').deleteAny('post')
        else ac.can('admin').createAny('post')
      }
    }),
    bench('@rbac/rbac x20', async () => {
      for (const action of checks) await rbacRbac.can('viewer', `post:${action}`)
    }),
    bench('easy-rbac x20', async () => {
      for (const action of checks) {
        try {
          await easyRbac.can('viewer', `post:${action}`)
        } catch {
          // deny throws
        }
      }
    }),
  )
})

test('Cold start: build + first check', async ({ bench }) => {
  await bench.compare(
    bench('@gentleduck/iam [mode: production]', async () => {
      const a = new IamMemoryAdapter({
        policies: [simplePolicy],
        roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
        assignments: { 'user-1': ['viewer'] },
        attributes: { 'user-1': {} },
      })
      const e = new IamEngine({ adapter: a, defaultEffect: 'deny', mode: 'production' })
      await e.can('user-1', 'read', { type: 'post', attributes: {} })
    }),
    bench('@gentleduck/iam [mode: development]', async () => {
      const a = new IamMemoryAdapter({
        policies: [simplePolicy],
        roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
        assignments: { 'user-1': ['viewer'] },
        attributes: { 'user-1': {} },
      })
      const e = new IamEngine({ adapter: a, defaultEffect: 'deny', mode: 'development' })
      await e.can('user-1', 'read', { type: 'post', attributes: {} })
    }),
    bench('@casl/ability', () => {
      const { can, build } = new AbilityBuilder(createMongoAbility)
      can('read', 'Post')
      const ability = build()
      ability.can('read', 'Post')
    }),
    bench('casbin', async () => {
      const m = newModel()
      m.addDef('r', 'r', 'sub, obj, act')
      m.addDef('p', 'p', 'sub, obj, act')
      m.addDef('g', 'g', '_, _')
      m.addDef('e', 'e', 'some(where (p.eft == allow))')
      m.addDef('m', 'm', 'g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act')
      const p = new StringAdapter('p, viewer, post, read')
      const e = await newEnforcer(m, p)
      await e.enforce('viewer', 'post', 'read')
    }),
    bench('accesscontrol', () => {
      const a = new AccessControl()
      a.grant('viewer').readAny('post')
      a.can('viewer').readAny('post')
    }),
    bench('@rbac/rbac', async () => {
      const r = RBAC({ enableLogger: false })({ viewer: { can: ['post:read'] } })
      await r.can('viewer', 'post:read')
    }),
    bench('easy-rbac', async () => {
      const r = new EasyRBAC({ viewer: { can: ['post:read'] } })
      await r.can('viewer', 'post:read')
    }),
  )
})
