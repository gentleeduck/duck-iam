import { compileTable } from '../core/engine/compiled/compiled.compile'
import { lookup } from '../core/engine/compiled/compiled.lookup'
import type { IEvalSignals } from '../core/evaluate'
import type { AccessControl, IamRequest } from '../core/types'

/**
 * What production answers for `policies`: the compiled table, which asks `evaluatePolicyFast` about a policy with a
 * wildcard. Same parameters as `evaluate`, so a test can put the two side by side.
 */
export function tableVerdict(
  policies: AccessControl.IPolicy[],
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect = 'deny',
  combine: AccessControl.PolicyCombine = 'and',
  onPolicyError?: AccessControl.PolicyErrorHandler,
  signals?: IEvalSignals,
): boolean {
  const table = compileTable([], policies, combine)
  return lookup(table, request.action, request.resource.type, request, defaultEffect, onPolicyError, signals)
}
