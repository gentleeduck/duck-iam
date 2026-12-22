import type { AppAction, AppResource } from '@blogduck/shared'
import type { IamEngine } from '@gentleduck/iam'
import { IAM_ACCESS_ENGINE_TOKEN, iamNestAccessGuard } from '@gentleduck/iam/server/nest'
import { type CanActivate, type ExecutionContext, Inject, Injectable } from '@nestjs/common'

@Injectable()
export class AccessGuard implements CanActivate {
  private check: (context: ExecutionContext) => Promise<boolean>

  constructor(@Inject(IAM_ACCESS_ENGINE_TOKEN) engine: IamEngine<AppAction, AppResource>) {
    // The default getUserId reads `req.user.id`, which sessionMiddleware sets from a verified session. Without one an
    // @Authorize route answers 401.
    this.check = iamNestAccessGuard(engine)
  }

  async canActivate(context: ExecutionContext): Promise<boolean> {
    return this.check(context)
  }
}
