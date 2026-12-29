import type { IamAdapter } from '../core/types'

/**
 * What a report is about. Only the `console.warn` fallback words the kinds differently: `onPolicyError` gets the same
 * `(err, { adapter, rowId })` for each.
 */
export type IamRowReportKind = 'row' | 'sweep'

/** The words in front of the row id in the fallback warning. A sweep that could not finish has no bad row to name. */
const FALLBACK_LABEL: Readonly<Record<IamRowReportKind, string>> = {
  row: 'malformed row',
  sweep: 'unfinished sweep',
}

/**
 * Builds an adapter's `_reportPolicyError`: routes a bad row to `onPolicyError`, or warns when no handler is set,
 * so something always names it. Shared by every adapter whose config carries `onPolicyError`.
 * SECURITY: a handler whose promise rejects, as an arrow that returns a pager client's promise does, is logged with
 * `console.error` and otherwise ignored. Up to 6.0.1 the rejection was left unhandled, which ends the process on Node
 * and Deno. A handler that throws still throws.
 */
export function iamRowErrorReporter<TAdapter extends string>(
  adapter: TAdapter,
  onPolicyError: IamAdapter.RowErrorHandler<TAdapter> | undefined,
): (err: Error, rowId: string, kind?: IamRowReportKind) => void {
  return (err, rowId, kind = 'row') => {
    if (onPolicyError) {
      // The type says `void`, which an async function is too.
      const returned: unknown = onPolicyError(err, { adapter, rowId })
      settleQuietly(adapter, returned)
      return
    }
    console.warn(`[@gentleduck/iam:${adapter}] ${FALLBACK_LABEL[kind]} "${rowId}": ${err.message}`)
  }
}

/** Handles the rejection of `returned` when it is a thenable, by logging it; reading `then` can throw too. */
function settleQuietly(adapter: string, returned: unknown): void {
  if ((typeof returned !== 'object' && typeof returned !== 'function') || returned === null) return
  try {
    const then: unknown = Reflect.get(returned, 'then')
    if (typeof then !== 'function') return
    then.call(returned, undefined, (reason: unknown) => {
      try {
        console.error(`[@gentleduck/iam:${adapter}] onPolicyError rejected:`, reason)
      } catch {
        // Nowhere left to say it, such as a closed stdout.
      }
    })
  } catch {
    // A `then` that cannot be read or called: there is no promise to handle.
  }
}
