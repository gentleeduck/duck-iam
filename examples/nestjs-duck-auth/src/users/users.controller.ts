import type { Identities, Sessions } from '@gentleduck/auth/core'
import { CurrentIdentity, CurrentSession, NestExceptionFilter } from '@gentleduck/auth/server/nestjs'
import { Controller, Get, Inject, UseFilters, UseGuards } from '@nestjs/common'
import { DuckAuthGuard } from '../auth/auth.guard'
import type { UserProfile } from '../auth/auth.profile'
import { Authorize } from '../iam/iam.decorators'
import { IamGuard } from '../iam/iam.guard'
import { UsersService } from './users.service'

@Controller('users')
@UseGuards(DuckAuthGuard)
@UseFilters(NestExceptionFilter)
export class UsersController {
  // The service is imported as a value and named in `@Inject`: Nest finds a constructor's dependencies at runtime, and
  // a type-only import leaves it nothing to find, so the app would exit at boot.
  constructor(@Inject(UsersService) private readonly usersService: UsersService) {}

  @Get('me')
  me(@CurrentSession() session: Sessions.Me, @CurrentIdentity() identity: Identities.Me<UserProfile>) {
    if (identity?.profile && session.identityId) {
      this.usersService.upsert(session.identityId, identity.profile)
    }

    return {
      ok: true as const,
      code: 'USERS_ME_OK' as const,
      data: session.identityId ? this.usersService.findById(session.identityId) : null,
    }
  }

  @Get()
  @UseGuards(IamGuard)
  @Authorize({ action: 'read', resource: 'user' })
  listAll() {
    return {
      ok: true as const,
      code: 'USERS_LIST_OK' as const,
      data: this.usersService.findAll(),
    }
  }
}
