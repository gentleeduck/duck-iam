import { baseExternal, createTsdownConfig } from '@gentleduck/tsdown-config'

export default createTsdownConfig({
  entry: {
    index: 'src/index.ts',
    'core/index': 'src/core/index.ts',
    'core/validate/index': 'src/core/validate/index.ts',
    // Split sub-modules so consumers who don't use builder / explain /
    // schema get them tree-shaken away even with eager imports.
    'core/builder/index': 'src/core/builder/index.ts',
    'core/explain/index': 'src/core/explain/index.ts',
    'core/schema/index': 'src/core/schema/index.ts',

    // Adapters
    'adapters/memory/index': 'src/adapters/memory/index.ts',
    'adapters/file/index': 'src/adapters/file/index.ts',
    'adapters/prisma/index': 'src/adapters/prisma/index.ts',
    'adapters/drizzle/index': 'src/adapters/drizzle/index.ts',
    'adapters/drizzle/pg/index': 'src/adapters/drizzle/pg/index.ts',
    'adapters/drizzle/mysql/index': 'src/adapters/drizzle/mysql/index.ts',
    'adapters/drizzle/sqlite/index': 'src/adapters/drizzle/sqlite/index.ts',
    'adapters/http/index': 'src/adapters/http/index.ts',
    'adapters/redis/index': 'src/adapters/redis/index.ts',

    // Invalidators
    'invalidators/redis/index': 'src/invalidators/redis/index.ts',

    // Observability
    'observability/metrics/index': 'src/observability/metrics/index.ts',

    // Server
    'server/express/index': 'src/server/express/index.ts',
    'server/nest/index': 'src/server/nest/index.ts',
    'server/hono/index': 'src/server/hono/index.ts',
    'server/next/index': 'src/server/next/index.ts',
    'server/generic/index': 'src/server/generic/index.ts',

    // Client
    'client/react/index': 'src/client/react/index.ts',
    'client/vue/index': 'src/client/vue/index.ts',
    'client/vanilla/index': 'src/client/vanilla/index.ts',

    // Devtools (React). Two entries, two dependency contracts: `dt` is
    // self-contained, `dt/v2` is built on duck-ui - see src/dt/v2/index.ts.
    'dt/index': 'src/dt/index.ts',
    'dt/v2/index': 'src/dt/v2/index.ts',
  },
  external: [
    ...baseExternal,
    'vue',
    '@prisma/client',
    'drizzle-orm',
    'drizzle-orm/pg-core',
    'drizzle-orm/mysql-core',
    'drizzle-orm/sqlite-core',
    'hono',
    '@nestjs/common',
    '@nestjs/core',
    'express',
    'next',
    'next/server',
    'ioredis',
    'redis',
    /^@gentleduck\/registry-ui($|\/)/,
    /^@gentleduck\/libs($|\/)/,
    /^@gentleduck\/variants($|\/)/,
    /^@gentleduck\/primitives($|\/)/,
    /^@gentleduck\/hooks($|\/)/,
    /^@gentleduck\/vim($|\/)/,
    /^@gentleduck\/motion($|\/)/,
    'lucide-react',
  ],
  // INFO: only the CommonJS build may `require('crypto')`, for Node 18, which has no global `crypto` to make an
  // assignment id with (`src/adapters/drizzle/uuid-v7.ts`). In the ESM build the flag drops that code.
  format: {
    esm: { define: { __IAM_CJS__: 'false' } },
    cjs: { define: { __IAM_CJS__: 'true' } },
  },
})
