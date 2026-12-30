import type { Request } from 'express'

/** Reads a route param as a plain string, narrowing away Express 5's `string | string[]`. */
export function paramId(req: { params: Request['params'] }, name = 'id'): string {
  const value = req.params[name]
  if (typeof value !== 'string') throw new Error(`missing path param: ${name}`)
  return value
}
