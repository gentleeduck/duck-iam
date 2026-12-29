import type { IamPrimitives } from './primitives'

/**
 * One evaluation in flight: the subject asking, the resource it names, and the environment. Type-only.
 * The model those are checked against lives in `AccessControl`.
 */
export namespace IamRequest {
  /**
   * A role assignment limited to a tenant, organization or workspace (e.g. `editor` in `org-acme`).
   *
   * @template TRole  - Union of valid role IDs.
   * @template TScope - Union of valid scope strings.
   */
  export interface IScopedRole<TRole extends string = string, TScope extends string = string> {
    readonly role: TRole
    /** The scope this role assignment is restricted to. */
    readonly scope?: TScope
    /**
     * Attributes of this one grant. A condition reads them by position only, as `subject.grants.0.attributes.department`
     * reads the first grant held at the request's scope; a path with `[]` never resolves. Read through
     * {@link ISubject.grants}, not `subject.scopedRoles`, whose places hold every tenant's grants.
     * Distinct from the subject-wide {@link ISubject.attributes}; undefined when the adapter stores none.
     */
    readonly attributes?: IamPrimitives.Attributes
  }

  /**
   * Authenticated user or service making the request; the engine builds it via `resolveSubject(subjectId)`.
   *
   * @template TRole  - Union of valid role IDs.
   * @template TScope - Union of valid scope strings.
   */
  export interface ISubject<TRole extends string = string, TScope extends string = string> {
    /** Unique identifier (user ID, service account ID). */
    readonly id: string
    /** Effective roles after inheritance resolution. */
    readonly roles: readonly TRole[]
    /**
     * Scoped role assignments for multi-tenant authorization: every grant the subject holds, at every scope, in the
     * order its store answers them.
     * WARN: so a condition that reads a grant by its place here, as `subject.scopedRoles.0.attributes.risk`, may read a
     * grant held in another tenant. Read {@link grants} for the grants held at the request's scope.
     */
    readonly scopedRoles?: readonly IScopedRole<TRole, TScope>[]
    /**
     * The grants of {@link scopedRoles} held at the request's scope, as the engine merges their roles: in `'flat'` mode
     * those at that scope, in `'hierarchical'` mode those at it or above it, and under `scopeCombine: 'override'` those
     * of the nearest level that holds any. In their order in `scopedRoles`, which lists a role a grant passes on after
     * every grant, held where the grant holds it and with the grant's attributes. Empty when the request names no scope
     * or no grant is held there.
     * Set by the engine on every check before the conditions run, from the `scopedRoles` the check reads, after
     * `beforeEvaluate`: what a caller or a hook puts here is replaced. A condition reads a grant here by its place, as
     * `subject.grants.0.attributes.risk`.
     * When `beforeEvaluate` returns `scopedRoles`, each grant held keeps its place here and takes the attributes of
     * the grant it returned of the same role and scope, one whose attributes it left as they were first, so the two
     * lists never tell a check two things about one grant. It must return each grant held at the scope once, changed
     * or not: one more or one fewer of a role and scope held there is refused with `IAM_VALIDATION_FAILED`, as are
     * attributes nobody can read. A grant it adds of a role and scope not held merges no role, so it is not listed.
     * All of a role and scope it leaves out, while it keeps the role in `roles`, still merge it, so they are listed
     * as given.
     */
    readonly grants?: readonly IScopedRole<TRole, TScope>[]
    /** Subject attributes available to conditions. */
    readonly attributes: Readonly<IamPrimitives.Attributes>
  }

  /**
   * Target resource being accessed.
   *
   * @template TResource - Union of valid resource type strings.
   */
  export interface IResource<TResource extends string = string> {
    /** Resource type (e.g. `'post'`, `'comment'`, `'dashboard'`). */
    readonly type: TResource
    /** Specific instance ID (e.g. `'post-123'`). */
    readonly id?: string
    /** Resource attributes available to conditions. */
    readonly attributes: Readonly<IamPrimitives.Attributes>
  }

  /** Request-level context such as client IP, user agent or feature flags; custom keys are allowed. */
  export interface IEnvironment {
    readonly ip?: string
    readonly userAgent?: string
    /** Request timestamp in milliseconds since epoch. */
    readonly timestamp?: number
    /**
     * Evaluation clock in epoch ms, read by rules as `$environment.now`; the engine injects `Date.now()` when absent.
     * Set it in tests or a `beforeEvaluate` hook to pin the clock.
     */
    readonly now?: number
    /**
     * Not an environment key: the scope is its own argument, as in `engine.can(subject, action, resource, environment,
     * scope)`. SECURITY: a scope put here is read by no grant and no rule on `scope`, so the check runs unscoped and a
     * deny the scope carried is lost. Every server integration refuses one at run time too. The engine does not: a
     * condition may still read `environment.scope` from an environment that reaches it past this type.
     */
    readonly scope?: never
    readonly [key: string]: IamPrimitives.AttributeValue | undefined
  }

  /**
   * Complete authorization request the engine evaluates.
   *
   * @template TAction   - Union of valid action strings.
   * @template TResource - Union of valid resource strings.
   * @template TScope    - Union of valid scope strings.
   */
  export interface IAccessRequest<
    TAction extends string = string,
    TResource extends string = string,
    TScope extends string = string,
  > {
    readonly subject: ISubject
    /** Action being performed (e.g. `'read'`, `'update'`, `'delete'`). */
    readonly action: TAction
    readonly resource: IResource<TResource>
    /** Multi-tenant scope (e.g. `'org-acme'`). */
    readonly scope?: TScope
    readonly environment?: IEnvironment
  }
}
