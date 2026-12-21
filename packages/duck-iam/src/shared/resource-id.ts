/**
 * The route parameter that names the resource, as text. A catch-all route (`/files/*id` in Express 5, `[...id]` in Next)
 * hands over the list of path segments it matched, whatever the types say.
 * SECURITY: for a route parameter only. A query parameter or a body field that is sent twice is a list too, and as
 * `42/1` nobody denies the post 42 in it. The engine refuses a list.
 */
export function resourceIdOf(param: string | string[] | undefined): string | undefined {
  return Array.isArray(param) ? param.join('/') : param
}
