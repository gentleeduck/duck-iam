import { verifySession } from '@blogduck/shared/session'
import type { NextFunction, Request, Response } from 'express'

/** A request once `sessionMiddleware` has run: `user` is set only from a session the API verified. */
export interface SessionRequest extends Request {
  user?: { id: string }
}

/**
 * Sets `req.user` from the session in `Authorization: Bearer`, and leaves it unset when there is none or it does not
 * verify. `AccessGuard` and the controllers read the user from there and nowhere else.
 * SECURITY: a header such as `x-user-id` names no one, so a caller cannot claim to be another user.
 */
export function sessionMiddleware(secret: string) {
  return (req: SessionRequest, _res: Response, next: NextFunction): void => {
    const token = /^Bearer (\S+)$/i.exec(req.headers.authorization ?? '')?.[1]
    const userId = verifySession(token, secret)
    req.user = userId === null ? undefined : { id: userId }
    next()
  }
}
