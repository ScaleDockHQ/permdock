import type { KnipConfig } from "knip";

// Entries below are files something starts or loads by path: the `permdock`
// CLI through `permdock.config.ts`, `scripts/serve.ts`, or a test's child
// process.
const config: KnipConfig = {
  treatConfigHintsAsErrors: true,
  // The Vercel CLI is installed globally, not per repository.
  ignoreBinaries: ["vercel"],
  tags: ["-internal"],
  ignoreExportsUsedInFile: { interface: true, type: true },
  workspaces: {
    ".": {
      entry: ["scripts/*.{ts,mjs}"],
      project: ["*.{ts,mts}", "scripts/**/*.{ts,mjs}"],
      // Resolves debug's optional supports-color peer for every importer; nothing imports it.
      ignoreDependencies: ["supports-color"],
      // scripts/next-build.ts runs the `next` each example app installs.
      // MCP configs run marketing's `shadcn` through `pnpm exec`.
      // The database workflow and scripts/authz-latency.ts run the Supabase CLI next-better-supabase installs.
      ignoreBinaries: ["next", "shadcn", "agent-browser", "supabase"],
    },
    "apps/docs": {
      // `@permdock/ui` code blocks import shiki, which Next.js externalises; it must resolve from the app.
      ignoreDependencies: ["shiki"],
    },
    "apps/marketing": {
      // The @permdock recipes are registry sources shadcn build reads.
      entry: ["registry/**/*.tsx"],
      // The -native recipes import React Native Reusables, stubbed by registry/types.
      ignoreUnresolved: ["@/components/ui/button", "@/components/ui/text"],
    },
    "apps/examples/*": {
      // Example sources are read as documentation; their exports show the shape.
      entry: ["src/**/*.{ts,tsx,vue,svelte}"],
    },
    "apps/examples/react-router": { entry: ["app/**/*.{ts,tsx}"] },
    "apps/examples/expo": {
      entry: ["src/**/*.{ts,tsx}"],
      // Expo resolves these native peers and config plugins at build time.
      ignoreDependencies: [
        "babel-plugin-react-compiler",
        "expo-modules-core",
        "expo-updates",
      ],
    },
    "apps/examples/monorepo": {
      entry: ["permdock.config.ts", "src/**/*.ts", "packages/*/src/**/*.ts"],
    },
    "apps/examples/next": {
      entry: ["permdock.config.ts", "src/**/*.{ts,tsx}"],
    },
    "apps/examples/supabase-rls": {
      entry: ["permdock.config.ts", "src/**/*.ts"],
    },
    "apps/examples/supabase": {
      entry: ["permdock.config.ts", "src/**/*.ts", "tests/stack/*.test.ts"],
    },
    "apps/examples/next-better-supabase": {
      entry: [
        "permdock.config.ts",
        "better-supabase.config.ts",
        "scripts/*.ts",
        "scripts/explain-bench/*.ts",
        "src/**/*.{ts,tsx}",
      ],
      // scripts/next-baseline.ts loads perf/routes.ts by path and reads `offline`.
      ignoreIssues: { "perf/routes.ts": ["exports"] },
    },
    "packages/*": {},
    "packages/ui": {
      // shadcn and ReUI registry code is vendored whole, used or not.
      entry: ["src/**/*.{ts,tsx}"],
    },
    "packages/permdock": {
      // libpg-query: imported for PL/pgSQL bodies once the SQL readers parse them (decision 0077).
      // @supabase/ssr: tests/preset type-checks the generated preset files, which import it.
      ignoreDependencies: ["libpg-query", "@supabase/ssr"],
      entry: [
        "tests/cli/fixtures/*/permdock.config.ts",
        "tests/cli/fixtures/*/src/*.ts",
        // Loaded by path as the CLI's `policy` module.
        "tests/fixtures/rls-standard.ts",
        // The 0.26 codemod test reads this config by path.
        "tests/cli/codemod/fixtures/lienlink.permdock.config.ts",
        // scripts/runtime-perf.ts runs it as a child process.
        "tests/bench/scale-runner.ts",
        // `vitest run --config tests/bench/surfaces.vitest.config.ts` runs the surfaces runner.
        "tests/bench/surfaces.vitest.config.ts",
        "tests/bench/surfaces-runner.run.ts",
      ],
    },
    "tests/*": {},
    "tests/bundle": {
      entry: [
        "src/fixtures/rsc/{register,render}.ts",
        "src/fixtures/gen/{policy,usage}.ts",
        // The CLI loads this policy in a temporary project; the generated modules import valibot.
        "src/fixtures/gen-shake/policy.ts",
      ],
      ignoreDependencies: ["valibot"],
    },
    "tests/integration": {
      entry: [
        "fixtures/**/*.ts",
        "src/support/openai-resume.ts",
        // The scale baseline generates from this project in a temporary directory.
        "bench/fixtures/scale/project/*.ts",
      ],
      // The gitignored client `prisma generate` writes to src/support/prisma imports its runtime.
      ignoreDependencies: ["@prisma/client"],
    },
    "tests/nest-11": {
      // The suites live in packages/permdock and tests/integration; vitest.config.ts
      // aliases their `@nestjs/*` imports to these Nest 11 copies.
      ignoreDependencies: [
        "@nestjs/common",
        "@nestjs/core",
        "@nestjs/platform-express",
        "@nestjs/platform-fastify",
        "@permdock/integration",
        "permdock",
        "reflect-metadata",
        "rxjs",
      ],
    },
    "tests/runtimes": {
      entry: ["src/serve-{bun,deno}.ts", "src/worker.ts"],
      // The suite spawns the `deno` binary this package installs.
      ignoreDependencies: ["deno"],
    },
    "tests/types": { entry: ["src/*.ts"] },
    "tests/types/*": {
      // Listed so turbo builds them before this TypeScript version checks `../src`.
      ignoreDependencies: ["permdock", "zod"],
    },
  },
};

export default config;
