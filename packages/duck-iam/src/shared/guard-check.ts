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
 * `file.txt`, `STRAẞE.txt` reaches `strasse.txt`, and a name in decomposed form reaches its composed twin. Such an id,
 * one whose folded key (see `foldKeyOf`) is not its lower case, names a file no check on the id as sent or in lower case
 * covers, so it is refused, and so is one that holds a character some file systems drop, such as U+200D.
 */
export function iamCaseFoldOf(id: string): 'none' | 'lower' | 'refuse' {
  let upper = false
  for (let i = 0; i < id.length; i++) {
    const code = id.charCodeAt(i)
    if (code >= 65 && code <= 90) upper = true
    else if (code > 127) {
      if (IGNORABLE.test(id)) return 'refuse'
      const lower = id.toLowerCase()
      const key = foldKeyOf(id)
      if (key === undefined || key !== lower) return 'refuse'
      return lower === id ? 'none' : 'lower'
    }
  }
  return upper ? 'lower' : 'none'
}

/**
 * Characters some file systems and lookups drop from a name: the default-ignorable ones, such as U+200C, U+200D and
 * U+FEFF, and the format ones, such as the soft hyphen.
 */
const IGNORABLE = /[\p{Default_Ignorable_Code_Point}\p{Cf}]/u

/** Past this many rounds a key that is still changing is not taken. */
const MAX_FOLD_ROUNDS = 4

/**
 * The key `id` folds to: NFKC, then lower, upper and lower case, then NFC, again until it holds still, as `ẞ` folds to
 * `ß`, then `SS`, then `ss`. `undefined` for one that does not hold still within {@link MAX_FOLD_ROUNDS} rounds.
 */
function foldKeyOf(id: string): string | undefined {
  let key = id
  for (let round = 0; round < MAX_FOLD_ROUNDS; round++) {
    const next = key.normalize('NFKC').toLowerCase().toUpperCase().toLowerCase().normalize('NFC')
    if (next === key) return key
    key = next
  }
  return undefined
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
 * How a guard checks an id its default read from the route: `'none'` once, as sent, `'lower'` in lower case as well.
 * Call it right after the default read, before any extractor of the app's own runs.
 * SECURITY: an id a file system may fold further than lower case does is refused here. Refused only when the check
 * ran, after `getResourceAttributes`, a loader that failed on such an id, as one that cannot find it does, turned the
 * refusal into a failure, which Nest's `onError` may answer `true` to.
 * @throws `IAM_VALIDATION_FAILED` for such an id; see {@link iamCaseFoldOf}.
 */
export function iamRouteIdFold(id: string | undefined): 'none' | 'lower' {
  if (id === undefined) return 'none'
  const fold = iamCaseFoldOf(id)
  return fold === 'refuse' ? iamRefuseFurtherFolding() : fold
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
  /** What {@link iamRouteIdFold} answered for the id, when the guard asked it already. */
  knownFold?: 'none' | 'lower',
): Promise<boolean> {
  const sent = resource.id
  const fold = knownFold ?? iamRouteIdFold(sent)
  const allowed = await engine.can(userId, action, resource, environment, scope)
  if (!allowed || sent === undefined || fold === 'none') return allowed
  const id = sent.toLowerCase()
  const attributes = attributesOf === undefined ? resource.attributes : await attributesOf(id)
  return engine.can(userId, action, { type: resource.type, id, attributes }, environment, scope)
}

/** The integrations whose guards and middleware say the notices below. */
type Framework = 'express' | 'hono' | 'nest' | 'next'

/** The sites, as `'express iamGuard'`, that said each notice already, so each says it at most once a process. */
const nestedNoticed = new Set<string>()
const besideNoticed = new Set<string>()

/**
 * Says once for each integration's setup `fn` that a `getResourceAttributes` answered the attributes nested under `attributes`, as
 * `{ attributes: { locked: true } }`: what the engine read as the attribute `attributes`, so a rule on `locked` saw
 * none.
 * SECURITY: a middleware's `getResource` answers a resource that holds the attributes, a guard's
 * `getResourceAttributes` the attributes themselves, so code copied from one to the other nests them, and a deny on one,
 * such as a locked post, never fires. TypeScript refuses that only in an object literal written at the return.
 * PERF: an answer with no own `attributes` key costs one lookup, and nothing is allocated. No getter is run.
 */
export function iamNoticeNestedAttributes(answer: unknown, framework: Framework, fn: string): void {
  if (typeof answer !== 'object' || answer === null) return
  const nested = Object.getOwnPropertyDescriptor(answer, 'attributes')
  if (nested === undefined || !('value' in nested)) return
  const inner: unknown = nested.value
  if (typeof inner !== 'object' || inner === null || Array.isArray(inner)) return
  for (const key in answer) if (key !== 'attributes') return
  const site = `${framework} ${fn}`
  if (nestedNoticed.has(site)) return
  nestedNoticed.add(site)
  console.warn(
    `[@gentleduck/iam:${framework}] ${fn}: getResourceAttributes answered the attributes under \`attributes\`, as ` +
      '{ attributes: { locked: true } }, so a rule reading resource.attributes.locked sees none and a deny on it ' +
      'never fires. Answer the attributes themselves, as { locked: true }.',
  )
}

/**
 * Says once for each integration's setup `fn` that a middleware's `getResource` answered a resource with a key beside `type`, `id` and
 * `attributes`, the only keys the engine reads, as `{ type, id, locked: true }`.
 * SECURITY: such a key is read as no attribute, so a deny on it, such as a locked post, never fires.
 * PERF: a few keys walked for each answer of a `getResource` of the app's own, and nothing is allocated; never called
 * for the middleware's own resource.
 */
export function iamNoticeResourceKeys(resource: unknown, framework: Framework, fn: string): void {
  if (typeof resource !== 'object' || resource === null) return
  for (const key in resource) {
    if (key === 'type' || key === 'id' || key === 'attributes') continue
    const site = `${framework} ${fn}`
    if (besideNoticed.has(site)) return
    besideNoticed.add(site)
    console.warn(
      `[@gentleduck/iam:${framework}] ${fn}: getResource answered a resource with the key ${JSON.stringify(key)} beside type, ` +
        'id and attributes, the only keys the engine reads, so a rule reading resource.attributes sees none of it ' +
        'and a deny on it never fires. Put it under attributes, as { type, id, attributes: { locked: true } }.',
    )
    return
  }
}
