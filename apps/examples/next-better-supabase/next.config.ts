import type { NextConfig } from "next";

import { createPermDockPlugin } from "permdock/next/plugin";

const config: NextConfig = {
  reactStrictMode: true,
  reactCompiler: true,
  typedRoutes: true,
  allowedDevOrigins: ["127.0.0.1"],
  cacheComponents: true,
  partialPrefetching: true,
  serverExternalPackages: ["pg"],
  headers() {
    const tools = [{ key: "Permissions-Policy", value: "tools=*" }];
    return [
      { source: "/:locale/:orgSlug/quotes", headers: tools },
      { source: "/:locale/:orgSlug/quotes/:id", headers: tools },
    ];
  },
  experimental: {
    authInterrupts: true,
    globalNotFound: true,
    requestInsights: true,
    // Type-checks page and layout props and return values.
    strictRouteTypes: true,
    typedEnv: true,
    // A barrel package outside Next's default list (`lucide-react` is in it).
    optimizePackageImports: ["@base-ui/react"],
    // Retries navigation, prefetch and Server Action requests after the browser reconnects.
    useOffline: true,
    // `permdock/next` taints the PermDock instance and options so they cannot reach a client component.
    taint: true,
    turbopackRustReactCompiler: true,
    // Pinned: the framework default may change between minors.
    instantInsights: { validationLevel: "warning" },
    // Read at `next build`; only the `test:e2e` build sets it.
    exposeTestingApiInProductionBuild:
      process.env["EXPOSE_TESTING_API"] === "1",
    // Keeps a long `next dev` session small: collect unreachable work after a day
    // and drop the compiled graph from memory after every cache snapshot.
    turbopackGc: { rootTtlMs: 24 * 60 * 60 * 1000 },
    turbopackMemoryEviction: "full",
    // A new git worktree starts from the main checkout's Turbopack cache.
    turbopackSeedCacheFromWorktree: true,
  },
};

export default createPermDockPlugin()(config);
