/**
 * Preloaded into the API that `api.test.ts` starts. Records the address `main.ts` asks to listen on, and the port it
 * got, in the file `LISTEN_REPORT` names. It binds 127.0.0.1 whatever was asked, so a test never opens the port to
 * the network.
 */
import { writeFileSync } from 'node:fs'
import http from 'node:http'

const report = process.env.LISTEN_REPORT
const listen = http.Server.prototype.listen as (...args: unknown[]) => http.Server

http.Server.prototype.listen = function (this: http.Server, ...args: unknown[]): http.Server {
  const [port, host] = args
  const askedHost = typeof host === 'string' ? host : null
  this.once('listening', () => {
    const address = this.address()
    const bound = typeof address === 'object' && address !== null ? address.port : null
    if (report !== undefined) writeFileSync(report, JSON.stringify({ askedHost, port: bound }))
  })
  const rest = typeof host === 'string' ? args.slice(2) : args.slice(1)
  return Reflect.apply(listen, this, [port, '127.0.0.1', ...rest])
}
