import { type AppAction, type AppResource, CHECKS } from '@blogduck/shared'
import type { IamEngine } from '@gentleduck/iam'
import { generateIamPermissionMap } from '@gentleduck/iam/server/generic'
import { IAM_ACCESS_ENGINE_TOKEN } from '@gentleduck/iam/server/nest'
import { Controller, Get, Inject, Req, UnauthorizedException } from '@nestjs/common'
import type { SessionRequest } from '../access/session.middleware'

@Controller('permissions')
export class PermissionsController {
  constructor(@Inject(IAM_ACCESS_ENGINE_TOKEN) private readonly engine: IamEngine<AppAction, AppResource>) {}

  @Get()
  async getPermissions(@Req() req: SessionRequest) {
    // No @Authorize here, so the guard lets every request through: the session decides whose map this is.
    if (req.user === undefined) throw new UnauthorizedException()

    return generateIamPermissionMap(this.engine, req.user.id, CHECKS)
  }
}
