import baseConfig from '@gentleduck/vitest-config'
import { defineConfig, mergeConfig } from 'vitest/config'

/**
 * Set in the workers of a mutation run, each with the tests in a copy of this package. Five read files from outside
 * it, the docs and the release workflow. The e2e files share one database, which the workers would drop under each
 * other, and a file that fails for that reason counts as a mutant caught.
 */
const inMutationRun = process.env.STRYKER_MUTATOR_WORKER !== undefined
const NOT_IN_A_MUTATION_RUN = [
  '**/doc-prose-accuracy.test.ts',
  '**/docs-code-blocks.test.ts',
  '**/docs-import-parity.test.ts',
  '**/docs-links.test.ts',
  '**/release-workflow.test.ts',
  '**/*.e2e.test.ts',
]

/**
 * Vitest's default `include` glob reaches the whole package, so `.stryker-tmp/`
 * has to be excluded by hand: a mutation sandbox is a full copy of `src`, and
 * the Stryker config deliberately keeps tests in it. It is gitignored and does
 * not belong in `bun run test`.
 */
export default mergeConfig(
  baseConfig,
  defineConfig({
    test: {
      globalSetup: inMutationRun ? [] : ['src/test/e2e-containers.ts'],
      // The benchmarks in `test` time the built package. Node has to load it natively: Vitest's module runner would put a
      // getter in front of every import.
      server: { deps: { external: [/\/packages\/duck-iam\/dist\//] } },
      exclude: [
        '**/node_modules/**',
        '**/dist/**',
        '**/cypress/**',
        '**/.{idea,git,cache,output,temp}/**',
        '.stryker-tmp/**',
        ...(inMutationRun ? NOT_IN_A_MUTATION_RUN : []),
      ],
    },
  }),
)
