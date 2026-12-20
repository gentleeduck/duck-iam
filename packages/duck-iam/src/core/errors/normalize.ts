/** Coerces an unknown catch value into a real `Error`, for callers that need one (an `onError` hook, `Error | null` state). */
export function toError(err: unknown): Error {
  return err instanceof Error ? err : new Error(String(err))
}

/** A value as text for an error: itself when it is text, else JSON, so that the list `["eq"]` does not read as `eq`. */
export function toErrorText(value: unknown): string {
  if (typeof value === 'string') return value
  try {
    return JSON.stringify(value) ?? String(value)
  } catch {
    return String(value)
  }
}

/** A catch value's message, for callers that only log or report a string (never construct an `Error` just to read `.message`). */
export function toErrorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}
