import {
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
  create(@Req() req: SessionRequest, @Body() body: { title: string; body: string }) {
    // The author is the session's user. The guard already answered 401 without one; this keeps the type honest.
    if (req.user === undefined) throw new UnauthorizedException()
    return this.posts.create(req.user.id, body)
  }

  @Put(':id')
  @Authorize({ action: 'update', resource: 'post' })
  update(@Param('id', ParseIntPipe) id: number, @Body() body: { title?: string; body?: string }) {
    return this.posts.update(id, body)
  }

  @Delete(':id')
  @Authorize({ action: 'delete', resource: 'post' })
  remove(@Param('id', ParseIntPipe) id: number) {
    return this.posts.remove(id)
  }
}
