import { throwIamError } from '../core/errors'

/**
 * The route parameter that names the resource, as text. A catch-all route (`/files/*id` in Express 5, `[...id]` in Next)
 * hands over the list of path segments it matched, whatever the types say.
 * SECURITY: for a route parameter only. A query parameter or a body field that is sent twice is a list too, and as
 * `42/1` nobody denies the post 42 in it. The engine refuses a list.
 * SECURITY: a rule on the id has to see the path the handler opens. `path.join` opens `public/../private` as `private`
 * and `path.resolve` opens `/private` from the root, so an id with an empty, `.` or `..` segment, or with a `\`, is
 * refused. A router that decodes `%2F` inside a `:id` hands over such a path as well.
 */
export function resourceIdOf(param: string | string[] | undefined): string | undefined {
  const id = Array.isArray(param) ? param.join('/') : param
  if (typeof id === 'string' && !namesOnePath(id)) {
    throwIamError('IAM_VALIDATION_FAILED', {
      kind: 'request',
      issues: ['resource.id: a path with an empty, `.` or `..` segment, or with a `\\`, is refused'],
    })
  }
  return id
}

/** Whether `id` names a path one way only: no `\`, and no empty, `.` or `..` segment between its slashes. */
function namesOnePath(id: string): boolean {
  if (id.includes('\\')) return false
  if (!id.includes('/')) return id !== '.' && id !== '..'
  return id.split('/').every((segment) => segment !== '' && segment !== '.' && segment !== '..')
}
