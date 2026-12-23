import 'reflect-metadata'
import { sessionSecret } from '@blogduck/shared/session'
import { NestFactory } from '@nestjs/core'
import { sessionMiddleware } from './access/session.middleware'
import { AppModule } from './app.module'

async function bootstrap() {
  // Read first, so the API does not start without the key it checks sessions with.
  const secret = sessionSecret()
  const app = await NestFactory.create(AppModule)

  // SECURITY: browsers may call the API from the web app's origin alone. Another site's page gets no CORS grant, so it
  // can neither send the session header nor read an answer.
  app.enableCors({
    allowedHeaders: ['authorization', 'content-type'],
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    origin: [process.env.WEB_ORIGIN || 'http://localhost:3003'],
  })
  app.use(sessionMiddleware(secret))

  const port = process.env.PORT ?? 3001
  // SECURITY: loopback unless API_HOST names another address, so the API is not reachable from the network by default.
  const host = process.env.API_HOST || '127.0.0.1'
  await app.listen(port, host)

  console.log(`API running on http://${host.includes(':') ? `[${host}]` : host}:${port}`)
}

bootstrap()
