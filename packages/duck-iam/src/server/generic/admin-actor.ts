import { isThenable } from '../../shared/hook-answer'
import { type IamAdminActor, iamAdminActorOptions } from './index'

/**
 * {@link iamAdminActorOptions}, awaiting a `getMutationActor` that answers a promise first.
 * SECURITY: `getMutationActor` is typed as synchronous, but one can be async in plain JavaScript or through a cast. Its
 * promise named no one, so every write was recorded as nobody's, and a rejection went unhandled, which stops the
 * process. The routers call this inside the audited handler, so one that throws or rejects refuses the write.
 * NOTE: the routers' own, and not exported from `server/generic`, so the public helper keeps its synchronous signature.
 */
export async function iamSettledAdminActorOptions(
  actor: IamAdminActor | undefined,
  map: ((actor: IamAdminActor) => string | undefined) | undefined,
): Promise<{ actor?: string }> {
  if (actor === undefined || map === undefined) return iamAdminActorOptions(actor, map)
  const named = map(actor)
  const settled = isThenable(named) ? await named : named
  return iamAdminActorOptions(actor, () => settled)
}
