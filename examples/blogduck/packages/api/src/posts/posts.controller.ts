import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  Get,
  Inject,
  Param,
  ParseIntPipe,
  Post,
  Put,
  Req,
  UnauthorizedException,
} from '@nestjs/common'
import { Authorize } from '../access/authorize'
import type { SessionRequest } from '../access/session.middleware'
import { PostsService } from './posts.service'

/**
 * The fields of a post a client may write, picked from the request body.
 * SECURITY: the author is the session's user and the id is the database's, so a body that names either changes
 * neither. Passed on whole, an editor's edit could hand a post to another author.
 */
function writableFields(body: unknown): { title?: string; body?: string } {
  const sent = (typeof body === 'object' && body !== null ? body : {}) as Record<string, unknown>
  const fields: { title?: string; body?: string } = {}
  if (typeof sent.title === 'string') fields.title = sent.title
  if (typeof sent.body === 'string') fields.body = sent.body
  return fields
}

@Controller('posts')
export class PostsController {
  // WARN: `@Inject` names the class, so the import stays a value import. Imported as a type only, which biome's
  // useImportType suggests when nothing else uses the class as a value, the class is gone from the decorator metadata
  // and Nest cannot inject it: the API does not start.
  constructor(@Inject(PostsService) private readonly posts: PostsService) {}

  @Get()
  findAll() {
    return this.posts.findAll()
  }

  @Post()
  @Authorize({ action: 'create', resource: 'post' })
  create(@Req() req: SessionRequest, @Body() body: unknown) {
    // The author is the session's user. The guard already answered 401 without one; this keeps the type honest.
    if (req.user === undefined) throw new UnauthorizedException()
    const { title, body: text } = writableFields(body)
    if (title === undefined || text === undefined) throw new BadRequestException('A post needs a title and a body.')
    return this.posts.create(req.user.id, { body: text, title })
  }

  @Put(':id')
  @Authorize({ action: 'update', resource: 'post' })
  update(@Param('id', ParseIntPipe) id: number, @Body() body: unknown) {
    const fields = writableFields(body)
    if (fields.title === undefined && fields.body === undefined) {
      throw new BadRequestException('An edit changes the title or the body.')
    }
    return this.posts.update(id, fields)
  }

  @Delete(':id')
  @Authorize({ action: 'delete', resource: 'post' })
  remove(@Param('id', ParseIntPipe) id: number) {
    return this.posts.remove(id)
  }
}
