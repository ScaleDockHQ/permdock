import type { NextConfig } from "next";

import { withWorkflow } from "workflow/next";

const config: NextConfig = {
  reactStrictMode: true,
  allowedDevOrigins: ["127.0.0.1"],
  experimental: {
    authInterrupts: true,
    globalNotFound: true,
    requestInsights: true,
    // Type-checks page and layout props and return values.
    strictRouteTypes: true,
    typedEnv: true,
    // Retries navigation, prefetch and Server Action requests after the browser reconnects.
    useOffline: true,
    // Keeps a long `next dev` session small: collect unreachable work after a day
    // and drop the compiled graph from memory after every cache snapshot.
    turbopackGc: { rootTtlMs: 24 * 60 * 60 * 1000 },
    turbopackMemoryEviction: "full",
    // A new git worktree starts from the main checkout's Turbopack cache.
    turbopackSeedCacheFromWorktree: true,
  },
};

export default withWorkflow(config);
