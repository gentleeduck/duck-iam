import 'reflect-metadata'
import { NestFactory } from '@nestjs/core'
import { AppModule } from './app.module'

async function bootstrap() {
  const app = await NestFactory.create(AppModule)
  // SECURITY: CORS that answers any Origin with credentials lets every page the browser opens read signed-in answers.
  // So CORS stays off, and the browser refuses those reads, unless WEB_ORIGIN names the one web app that may call
  // this API with the session cookie. A WEB_ORIGIN that is not a URL stops the start.
  const webOrigin = process.env.WEB_ORIGIN
  if (webOrigin) app.enableCors({ origin: new URL(webOrigin).origin, credentials: true })
  const port = Number(process.env.PORT ?? 3000)
  // Loopback unless HOST says otherwise: Nest's default is every interface, and this is a demo with known passwords.
  const host = process.env.HOST ?? '127.0.0.1'
  await app.listen(port, host)
  console.log(`duck-auth NestJS example on http://${host}:${port}`)
}

bootstrap()
