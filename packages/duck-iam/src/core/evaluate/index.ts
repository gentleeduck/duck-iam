// SECURITY: the raw `evaluatePolicy` / `evaluatePolicyFast` are not re-exported; they carry no `allowFailOpen`
// gate, so the gated wrappers below are the public names.
export type { IEvalSignals, IVoteSource } from './evaluate'
export { VALID_POLICY_COMBINES } from './evaluate.libs'
export { iamEvaluate, iamEvaluatePolicy, iamEvaluatePolicyFast, iamIndexPolicy } from './evaluate.public'
export type { Evaluate } from './evaluate.types'
