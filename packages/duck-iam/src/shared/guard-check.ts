import type { IamEngine } from '../core'
import type { AccessControl, IamPrimitives, IamRequest } from '../core/types'

/** What a guard's `getResourceAttributes` answers. */
export type IamAttributesAnswer = Readonly<IamPrimitives.Attributes> | Promise<Readonly<IamPrimitives.Attributes>>

/**
 * Whether `id` reads otherwise in lower case. An ASCII id is scanned in place, since `toLowerCase` allocates a copy on
 * every call, even one that changes nothing; an id with any other character is asked the slow way.
 */
export function iamFoldsToOther(id: string): boolean {
  for (let i = 0; i < id.length; i++) {
    const code = id.charCodeAt(i)
    if (code >= 65 && code <= 90) return true
    if (code > 127) return id !== id.toLowerCase()
  }
  return false
}

/**
 * A guard's check of an id its default read from the route: as sent, and, where it holds an upper-case letter, in
 * lower case as well, with the attributes `attributesOf` loads for that id. Both must allow.
 * SECURITY: Express routes in any case, and a file system that folds case, as macOS's and Windows' do, serves
 * `secret.txt` for `/files/SECRET.TXT` on every framework, so a deny written on `secret.txt` held only for the id as
 * sent. A rule on such an id must name it in lower case, or the app passes its own `getResourceId`.
 * SECURITY: the lower-case id's own attributes, not the sent id's. A loader that fails refuses the request.
 * NOTE: an id with no upper-case letter is checked once, as before, and nothing is allocated for it.
 */
export async function iamCanRouteId<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  userId: string,
  action: TAction,
  resource: IamRequest.IResource<TResource>,
  environment: IamRequest.IEnvironment | undefined,
  scope: TScope | undefined,
  attributesOf: ((id: string) => IamAttributesAnswer) | undefined,
): Promise<boolean> {
  const allowed = await engine.can(userId, action, resource, environment, scope)
  const sent = resource.id
  if (!allowed || sent === undefined || !iamFoldsToOther(sent)) return allowed
  const id = sent.toLowerCase()
  const attributes = attributesOf === undefined ? resource.attributes : await attributesOf(id)
  return engine.can(userId, action, { type: resource.type, id, attributes }, environment, scope)
}
