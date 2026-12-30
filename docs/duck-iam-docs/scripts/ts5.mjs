// Stands in for `typescript` when TypeDoc imports it (see ts5-hook.mjs). It loads the TypeScript 5 copy this package
// pins with require() and hands that module over as the default export, which is the only form TypeDoc imports.
// Sending the import straight to typescript.js does not work everywhere: on Node 25.8, through a node_modules that is
// a symlink, the ESM loader hands over an empty default and TypeDoc fails on `ts.SyntaxKind`.
import { createRequire } from 'node:module'

const require = createRequire(new URL('../package.json', import.meta.url))
// An absolute path, so the hook that sends `typescript` here is not asked again.
const path = require.resolve('typescript')
const ts = require(path)

if (typeof ts?.version !== 'string' || !ts.version.startsWith('5.') || typeof ts.SyntaxKind !== 'object') {
  throw new Error(`docs:api needs TypeScript 5 for TypeDoc, but ${path} gave version ${ts?.version}`)
}

export default ts
