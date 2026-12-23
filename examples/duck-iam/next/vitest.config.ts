import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vitest/config'

// Next resolves the `@/` alias from tsconfig.json's `paths`; Vitest needs it spelled out.
export default defineConfig({
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
})
