import type { IamEngine } from '../core'
import { throwIamError } from '../core/errors'
import type { AccessControl, IamPrimitives, IamRequest } from '../core/types'

/** What a guard's `getResourceAttributes` answers. */
export type IamAttributesAnswer = Readonly<IamPrimitives.Attributes> | Promise<Readonly<IamPrimitives.Attributes>>

/**
 * How an id read from a path folds on a file system that ignores case: `'none'` where it names itself alone, `'lower'`
 * where its lower case is another id, and `'refuse'` where the file system may fold it further than lower case does.
 * An ASCII id is scanned in place, since `toLowerCase` allocates a copy on every call, even one that changes nothing.
 * SECURITY: a file system folds more than `toLowerCase`: `ſecret.txt` reaches `secret.txt`, `ﬁle.txt` reaches
 * `file.txt`, and a name in decomposed form reaches its composed twin. Such an id, one whose canonical form (NFKC, then
 * upper and lower case, then NFC) is not its lower case, names a file no check on the id as sent or in lower case
 * covers, so it is refused.
 */
export function iamCaseFoldOf(id: string): 'none' | 'lower' | 'refuse' {
  let upper = false
  for (let i = 0; i < id.length; i++) {
    const code = id.charCodeAt(i)
    if (code >= 65 && code <= 90) upper = true
    else if (code > 127) {
      const lower = id.toLowerCase()
      if (id.normalize('NFKC').toUpperCase().toLowerCase().normalize('NFC') !== lower) return 'refuse'
      return lower === id ? 'none' : 'lower'
    }
  }
  return upper ? 'lower' : 'none'
}

/** Whether `id` needs more than one check as sent: see {@link iamCaseFoldOf}. */
export function iamFoldsToOther(id: string): boolean {
  return iamCaseFoldOf(id) !== 'none'
}

/**
 * Refuses an id {@link iamCaseFoldOf} says the file system may fold further than lower case does.
 * @throws `IAM_VALIDATION_FAILED`.
 */
export function iamRefuseFurtherFolding(): never {
  return throwIamError('IAM_VALIDATION_FAILED', {
    kind: 'request',
    issues: [
      'resource.id: the id holds a character a file system may fold into another name, as `ſ` into `s`; ' +
        'pass getResourceId',
    ],
  })
}

/**
 * A guard's check of an id its default read from the route: as sent, and, where it holds an upper-case letter, in
 * lower case as well, with the attributes `attributesOf` loads for that id. Both must allow.
 * SECURITY: Express routes in any case, and a file system that folds case, as macOS's and Windows' do, serves
 * `secret.txt` for `/files/SECRET.TXT` on every framework, so a deny written on `secret.txt` held only for the id as
 * sent. A rule on such an id must name it in lower case, or the app passes its own `getResourceId`.
 * SECURITY: the lower-case id's own attributes, not the sent id's. A loader that fails refuses the request.
 * SECURITY: an id the file system may fold further than lower case does is refused. See {@link iamCaseFoldOf}.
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
  const sent = resource.id
  const fold = sent === undefined ? 'none' : iamCaseFoldOf(sent)
  if (fold === 'refuse') iamRefuseFurtherFolding()
  const allowed = await engine.can(userId, action, resource, environment, scope)
  if (!allowed || sent === undefined || fold === 'none') return allowed
  const id = sent.toLowerCase()
  const attributes = attributesOf === undefined ? resource.attributes : await attributesOf(id)
  return engine.can(userId, action, { type: resource.type, id, attributes }, environment, scope)
}
