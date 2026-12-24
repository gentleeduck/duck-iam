import 'reflect-metadata'
import { NestFactory } from '@nestjs/core'
import { AppModule } from './app.module'

async function bootstrap() {
  const app = await NestFactory.create(AppModule)
  app.enableCors({ origin: true, credentials: true })
  const port = Number(process.env.PORT ?? 3000)
  // Loopback unless HOST says otherwise: Nest's default is every interface, and this is a demo with known passwords.
  const host = process.env.HOST ?? '127.0.0.1'
  await app.listen(port, host)
  console.log(`duck-auth NestJS example on http://${host}:${port}`)
}

bootstrap()
