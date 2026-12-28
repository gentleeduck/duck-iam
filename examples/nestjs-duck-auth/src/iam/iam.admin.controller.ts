import { NestExceptionFilter } from '@gentleduck/auth/server/nestjs'
import type { IamEngine } from '@gentleduck/iam'
import type { NestRequest } from '@gentleduck/iam/server/nest'
import { createIamAdminOperations, IAM_ACCESS_ENGINE_TOKEN } from '@gentleduck/iam/server/nest'
import {
  type ArgumentsHost,
  Body,
  Catch,
  Controller,
  Delete,
  type ExceptionFilter,
  Get,
  HttpException,
  Inject,
  Param,
  Post,
  Put,
  Req,
  UseFilters,
  UseGuards,
} from '@nestjs/common'
import type { Response } from 'express'
import { DuckAuthGuard } from '../auth/auth.guard'
import type { AppAction, AppResource, AppRole } from './iam.module'

type Engine = IamEngine<AppAction, AppResource, AppRole>
type AdminOps = ReturnType<typeof createIamAdminOperations<AppAction, AppResource, AppRole>>

@Catch(Error)
class AdminErrorFilter implements ExceptionFilter {
  catch(err: Error & { status?: number }, host: ArgumentsHost): void {
    if (err instanceof HttpException) throw err
    const res = host.switchToHttp().getResponse<Response>()
    const status = err.status ?? 500
    res.status(status).json({ ok: false, error: { status, message: err.message } })
  }
}

@UseGuards(DuckAuthGuard)
@UseFilters(NestExceptionFilter, AdminErrorFilter)
@Controller('iam/admin')
export class IamAdminController {
  /** The two list operations, for a caller who may read settings. */
  private readonly reads: AdminOps
  /** The operations that write the IAM store, for a caller who may read and update settings. */
  private readonly writes: AdminOps

  constructor(@Inject(IAM_ACCESS_ENGINE_TOKEN) engine: Engine) {
    // SECURITY: a write to the IAM store can grant any role, so it asks for `update` on settings as well as `read`.
    // One gate for every operation, on `read` alone, let a role meant only to look at the setup make itself admin
    // and revoke the real admin. Each gate answers with the caller's id, so the audit event and the admin write name
    // who made the change.
    const allowedTo = (actions: readonly ('read' | 'update')[]) => async (req: NestRequest) => {
      const userId = req.identity?.id
      if (!userId) return false
      for (const action of actions) {
        if (!(await engine.can(userId, action, { type: 'settings', attributes: {} }))) return false
      }
      return { id: userId }
    }
    this.reads = createIamAdminOperations(engine, { authorize: allowedTo(['read']) })
    this.writes = createIamAdminOperations(engine, { authorize: allowedTo(['read', 'update']) })
  }

  @Get('roles')
  listRoles(@Req() req: NestRequest) {
    return this.reads.listRoles(req)
  }

  @Get('policies')
  listPolicies(@Req() req: NestRequest) {
    return this.reads.listPolicies(req)
  }

  @Put('roles')
  saveRole(@Req() req: NestRequest, @Body() body: Parameters<AdminOps['saveRole']>[1]) {
    return this.writes.saveRole(req, body)
  }

  @Put('policies')
  savePolicy(@Req() req: NestRequest, @Body() body: Parameters<AdminOps['savePolicy']>[1]) {
    return this.writes.savePolicy(req, body)
  }

  @Post('subjects/:subjectId/roles')
  assignRole(
    @Req() req: NestRequest,
    @Param('subjectId') subjectId: string,
    @Body() body: Parameters<AdminOps['assignRole']>[2],
  ) {
    return this.writes.assignRole(req, subjectId, body)
  }

  @Delete('subjects/:subjectId/roles/:roleId')
  revokeRole(@Req() req: NestRequest, @Param('subjectId') subjectId: string, @Param('roleId') roleId: AppRole) {
    return this.writes.revokeRole(req, subjectId, roleId)
  }
}
