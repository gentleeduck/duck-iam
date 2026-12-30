# duck-iam docs

Content-only docs app: `content/docs/**` is consumed by the docs site build, not built here.
This package's own job is generating the API reference.

## Regenerating the API reference

```sh
bun run docs:api          # from this directory
bun run --cwd docs/duck-iam-docs docs:api   # from the repo root
```

Runs [TypeDoc](https://typedoc.org) + `typedoc-plugin-markdown` against `packages/duck-iam/src`
and writes plain `.md` files into `content/docs/api/generated/`, then converts them to `.mdx`.
Those files are generated output, not hand-edited — a wrong description means the JSDoc comment
in `packages/duck-iam/src` is wrong, not the generated file. TypeDoc has one entry point,
`src/index.ts`, so the pages cover the package root alone; the subpaths have no generated page.

To check the committed pages against the source without touching them, generate into a folder of
your own and compare:

```sh
NODE_OPTIONS="--import ./scripts/register-ts5-hook.mjs" bunx --no-install typedoc --out /tmp/iam-api
node scripts/mdxify-api.mjs /tmp/iam-api
diff -r /tmp/iam-api content/docs/api/generated
```

`scripts/mdxify-api.mjs` converts the folder it is given, and `content/docs/api/generated` when
given none.

### Why `docs:api` sets `NODE_OPTIONS`

This workspace pins TypeScript 7, which doesn't expose the programmatic compiler API yet (ships
the `tsc` binary only). TypeDoc needs that API, so this package pins its own `typescript@^5.9.3`.
`typedoc` itself hoists to the workspace root `node_modules`, though, so a plain run resolves the
workspace's TS 7 instead of the local 5.9.3 anyway — `scripts/ts5-hook.mjs` is a Node module
resolution hook (registered via `scripts/register-ts5-hook.mjs`) that redirects just `typedoc`'s
`import 'typescript'` to `scripts/ts5.mjs`, without touching resolution anywhere else in the
workspace. `ts5.mjs` loads this package's own TypeScript 5 copy with `require()` and hands it
over as the default export: on Node 25.8, through a `node_modules` that is a symlink, an ESM
import of `typescript.js` gives TypeDoc an empty default. It throws if the copy it finds is not
TypeScript 5.

### Why `typedoc.json` sets `skipErrorChecking`

TypeDoc builds the program from `tsconfig.typedoc.json` (the package's own tsconfig, minus test
files) using the pinned TS 5.9.3, not TS 7. A couple of generic-inference cases that TS 7 accepts
still report as errors under 5.9 (`http/index.ts`'s `iamAsScopeLiteral` call, `dt/panels/subjects.tsx`'s
`attempt` callback) — `bun run check-types` at the repo root is the real gate and is clean under
TS 7. `skipErrorChecking` tells TypeDoc to keep reading declarations past these version-specific
diagnostics rather than treat them as fatal.

### Why `typedoc.json` sets `disableGit`

So that "Defined in" links point at `main`. Left to itself, TypeDoc links to the commit it runs on, and that
commit is gone once the PR is squashed. In a git worktree it finds no repository at all and drops the links.

## Syncing to @duck-ui

`content/docs/**` here is the source of truth. Running `bun run sync-docs` from the repo root
copies every `.mdx` file into the sibling `@duck-ui` checkout's docs site
(`apps/duck/content/docs/duck-iam/`), backing up whatever was there first. Edit docs here, not
directly in `@duck-ui` — a direct edit there is overwritten by the next sync.
