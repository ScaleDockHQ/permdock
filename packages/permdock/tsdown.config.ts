/// <reference types="node" />

import { readFileSync } from "node:fs";
import { compile } from "svelte/compiler";
import { defineConfig } from "tsdown";

const SVELTE_SOURCES = ["Protected.svelte", "PermissionBoundary.svelte"];

function sveltePlugin(): {
  readonly name: string;
  resolveId: (
    source: string,
    importer: string | undefined,
  ) => { readonly id: string; readonly external: true } | null;
  transform: (
    code: string,
    id: string,
  ) => { readonly code: string; readonly map: unknown } | undefined;
  generateBundle: (this: {
    emitFile: (file: {
      readonly type: "asset";
      readonly fileName: string;
      readonly source: string;
    }) => string;
  }) => void;
} {
  return {
    name: "svelte",
    // The `svelte` export condition ships the component as source, so the
    // app's compiler builds it for SSR or the client.
    resolveId(source, importer) {
      if (
        SVELTE_SOURCES.some((name) => source === `./${name}`) &&
        importer?.endsWith("src/svelte/source.ts") === true
      ) {
        return { id: source, external: true };
      }
      return null;
    },
    generateBundle() {
      for (const name of SVELTE_SOURCES) {
        this.emitFile({
          type: "asset",
          fileName: `svelte/${name}`,
          source: readFileSync(`src/svelte/${name}`, "utf8").replace(
            "from './runtime.ts'",
            "from './runtime.js'",
          ),
        });
      }
    },
    transform(code, id) {
      if (!id.endsWith(".svelte")) {
        return undefined;
      }
      const result = compile(code, { filename: id, css: "injected" });
      // svelte 5.59 runs `init_operations` when this module is imported, and that
      // reads `window`. The precompiled entry imports it only in a browser, so a
      // Node import of `permdock/svelte` does not throw.
      const codeWithoutWindow = result.js.code.replace(
        "import 'svelte/internal/init-operations';\n",
        "if (typeof window !== \"undefined\") {\n\tawait import('svelte/internal/init-operations');\n}\n",
      );
      return { code: codeWithoutWindow, map: result.js.map };
    },
  };
}

function clientReferencePlugin(): {
  readonly name: string;
  resolveId: (
    source: string,
    importer: string | undefined,
  ) => { readonly id: string; readonly external: true } | null;
} {
  return {
    // The server entry imports the provider from the built
    // `react/provider-client.js` entry, so it stays a "use client" reference.
    name: "react-provider-reference",
    resolveId(source, importer) {
      if (
        (source === "../react/provider-client.js" ||
          source === "../react/provider-client-lazy.js") &&
        importer?.endsWith("src/next/provider.tsx") === true
      ) {
        return { id: source, external: true };
      }
      return null;
    },
  };
}

export default defineConfig({
  plugins: [sveltePlugin(), clientReferencePlugin()],
  // `sideEffects: false` in package.json promises consumers the same; externals
  // keep the default so a bare `import 'server-only'` survives.
  treeshake: { moduleSideEffects: [{ external: false, sideEffects: false }] },
  entry: [
    "src/index.ts",
    "src/app/index.ts",
    "src/seeds/index.ts",
    "src/approvals/index.ts",
    "src/jwt/index.ts",
    "src/react/index.ts",
    "src/react/lazy.ts",
    "src/react/provider-client.ts",
    "src/react/provider-client-lazy.ts",
    "src/react-native/index.ts",
    "src/next/index.ts",
    "src/next/plugin.ts",
    "src/next/client.tsx",
    "src/server/index.ts",
    "src/hono/index.ts",
    "src/express/index.ts",
    "src/fastify/index.ts",
    "src/elysia/index.ts",
    "src/nest/index.ts",
    "src/node/index.ts",
    "src/h3/index.ts",
    "src/sveltekit/index.ts",
    "src/astro/index.ts",
    "src/solid-start/index.ts",
    "src/tanstack-start/index.ts",
    "src/trpc/index.ts",
    "src/orpc/index.ts",
    "src/vue/index.ts",
    "src/svelte/index.ts",
    "src/svelte/source.ts",
    "src/svelte/runtime.ts",
    "src/solid/index.ts",
    "src/agent/index.ts",
    "src/ai-sdk/index.ts",
    "src/claude-agent/index.ts",
    "src/eve/index.ts",
    "src/openai/index.ts",
    "src/mcp/index.ts",
    "src/authzen/index.ts",
    "src/openapi/index.ts",
    "src/terminal/index.ts",
    "src/webmcp/index.ts",
    "src/workflow/index.ts",
    "src/workflow-sdk/index.ts",
    "src/delivery/index.ts",
    "src/resend/index.ts",
    "src/chat/index.ts",
    "src/chat-sdk/index.ts",
    "src/a2a/index.ts",
    "src/otel/index.ts",
    "src/scim/index.ts",
    "src/cloud/index.ts",
    "src/drizzle/index.ts",
    "src/prisma/index.ts",
    "src/kysely/index.ts",
    "src/supabase/index.ts",
    "src/supabase/middleware.ts",
    "src/supabase/client.ts",
    "src/ssf/index.ts",
    "src/better-auth/index.ts",
    "src/better-supabase/index.ts",
    "src/clerk/index.ts",
    "src/convex/index.ts",
    "src/pdp/index.ts",
    "src/compile/index.ts",
    "src/catalog/index.ts",
    "src/preset/index.ts",
    "src/cli/index.ts",
    "src/cli/bin.ts",
    "src/cli/generate/watch-worker.ts",
    "src/cli/plugins/rls.ts",
    "src/cli/plugins/supabase-hook.ts",
    "src/cli/plugins/supabase.ts",
    "src/cli/plugins/powersync.ts",
    "src/cli/plugins/better-supabase.ts",
    "src/cli/plugins/openapi.ts",
    "src/cli/plugins/scim.ts",
    "src/cli/plugins/schemas.ts",
    "src/cli/plugins/ui.ts",
    "src/cli/plugins/app.ts",
    "src/unplugin/index.ts",
    "src/testing/index.ts",
    "src/testing/core.ts",
    "src/testing/fixtures/index.ts",
    "src/testing/saas/index.ts",
    "src/testing/saas/permissions.ts",
  ],
  platform: "neutral",
  // The inlined CLI packages `sisteransi` and `fast-wrap-ansi` publish only
  // `main`, which the neutral platform does not read.
  inputOptions: { resolve: { mainFields: ["module", "main"] } },
  // `catalogFingerprint` is shared by `permdock/cloud`, the CLI and the build
  // plugins. Without its own chunk it lands with `parse-sink-events`, and every
  // importer then also loads the sink and the JSON Schema checker.
  outputOptions: {
    codeSplitting: {
      groups: [
        {
          name: "catalog-fingerprint",
          test: /src[\\/]core[\\/]catalog-fingerprint\.ts$/u,
          includeDependenciesRecursively: false,
        },
      ],
    },
  },
  dts: true,
  clean: true,
  // Only the pure-JS CLI helpers may be inlined, into the CLI chunks, so an app
  // that imports a runtime entry loads none of them. `oxc-parser` and
  // `libpg-query` load native or WASM files and `jiti` loads its Babel bundle
  // by a path relative to its own file, so none can be inlined; they load on
  // first use (decisions 0057 and 0077).
  deps: {
    // With `onlyBundle` set, builtins are no longer external by default.
    neverBundle: [/^#next\//u, /^node:/u],
    onlyBundle: [
      "@clack/core",
      "@clack/prompts",
      "ajv",
      "diff",
      "fast-deep-equal",
      "fast-string-truncated-width",
      "fast-string-width",
      "fast-uri",
      "fast-wrap-ansi",
      "fastest-levenshtein",
      "json-schema-traverse",
      "package-manager-detector",
      "require-from-string",
      "sisteransi",
      "smol-toml",
      "yaml",
    ],
  },
  exports: false,
});
