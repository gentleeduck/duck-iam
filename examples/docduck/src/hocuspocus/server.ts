import { Server } from '@hocuspocus/server'
import { beforeHandleMessage, onAuthenticate } from './auth-hook'
import { onLoadDocument, onStoreDocument } from './store-hook'

const HOST = process.env.HOCUSPOCUS_HOST ?? '127.0.0.1'
const PORT = Number(process.env.HOCUSPOCUS_PORT ?? 8888)

const server = new Server({
  address: HOST,
  port: PORT,
  onAuthenticate,
  beforeHandleMessage,
  onLoadDocument,
  onStoreDocument,
})

// WARN: `server.listen()` hands Node `address`, and Node's listen reads `host`, so it listens on every interface
// whatever `address` says. So listen on the HTTP server directly, and stop on a signal the way `listen()` would.
server.httpServer.listen({ host: HOST, port: PORT }, () => {
  console.log(`Hocuspocus server running on ws://${HOST}:${PORT}`)
})

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    void server.destroy().then(() => process.exit(0))
  })
}
