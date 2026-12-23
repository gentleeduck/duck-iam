import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

/**
 * The tests read `@gentleduck/iam` from its source, so they need no build of the
 * package first: CI's test job runs them without one. This file replaces
 * `vite.config.ts` for Vitest, so the TanStack Start plugins stay out.
 */
const iamSrc = fileURLToPath(
	new URL("../../../packages/duck-iam/src", import.meta.url),
);

export default defineConfig({
	resolve: {
		alias: [
			{ find: /^@gentleduck\/iam$/, replacement: `${iamSrc}/index.ts` },
			{
				find: /^@gentleduck\/iam\/(.+)$/,
				replacement: `${iamSrc}/$1/index.ts`,
			},
		],
		dedupe: ["react", "react-dom"],
	},
	test: {
		environment: "jsdom",
		include: ["src/**/*.test.{ts,tsx}"],
	},
});
