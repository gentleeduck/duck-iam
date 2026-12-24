import type { IamEngine } from '@gentleduck/iam'
import { IAM_ACCESS_ENGINE_TOKEN, iamNestAccessGuard, type NestRequest } from '@gentleduck/iam/server/nest'
import { type CanActivate, type ExecutionContext, Inject, Injectable } from '@nestjs/common'
import type { AppAction, AppResource } from './iam.module'

/**
 * Decides the route's `@Authorize` check for the signed-in identity. Runs after `DuckAuthGuard`, which resolves the
 * session and sets `req.identity`. duck-auth never sets `req.session`, so the subject is read from `req.identity`.
 */
@Injectable()
export class IamGuard implements CanActivate {
  private readonly check: (ctx: ExecutionContext) => Promise<boolean>

  constructor(@Inject(IAM_ACCESS_ENGINE_TOKEN) engine: IamEngine<AppAction, AppResource>) {
    this.check = iamNestAccessGuard(engine, {
      getUserId: (req: NestRequest) => req.identity?.id ?? null,
    })
  }

  canActivate(ctx: ExecutionContext): Promise<boolean> {
    return this.check(ctx)
  }
}
