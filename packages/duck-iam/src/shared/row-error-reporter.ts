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
 */
export function iamRowErrorReporter<TAdapter extends string>(
  adapter: TAdapter,
  onPolicyError: IamAdapter.RowErrorHandler<TAdapter> | undefined,
): (err: Error, rowId: string, kind?: IamRowReportKind) => void {
  return (err, rowId, kind = 'row') => {
    if (onPolicyError) {
      onPolicyError(err, { adapter, rowId })
      return
    }
    console.warn(`[@gentleduck/iam:${adapter}] ${FALLBACK_LABEL[kind]} "${rowId}": ${err.message}`)
  }
}
