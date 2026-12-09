import type { NextConfig } from "next";

/**
 * Hosts `next dev` accepts besides its own: Portless `*.localhost` names and
 * 127.0.0.1.
 */
const allowedDevOrigins = ["127.0.0.1", "localhost", "**.localhost"];

/**
 * Document security headers for every page. No nonce CSP: it forces dynamic
 * rendering and breaks the prerendered shells. HSTS stays on the Vercel
 * default.
 */
const documentSecurityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "X-Frame-Options", value: "SAMEORIGIN" },
  {
    key: "Content-Security-Policy",
    value: "frame-ancestors 'self'; base-uri 'none'",
  },
  {
    key: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), display-capture=()",
  },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin-allow-popups" },
];

export type CreateNextConfigOptions = {
  /**
   * `NODE_ENV` from the app's `env.ts`; production builds drop `console` calls
   * except `error` and `warn`.
   */
  readonly nodeEnv: "development" | "test" | "production";
  /**
   * `EXPOSE_TESTING_API` from the app's `env.ts`: exposes the `instant()`
   * testing API in a production build.
   */
  readonly exposeTestingApi: boolean;
};

export function createNextConfig(options: CreateNextConfigOptions): NextConfig {
  const githubActions = process.env["GITHUB_ACTIONS"] === "true";
  return {
    reactCompiler: true,
    typedRoutes: true,
    reactStrictMode: true,
    poweredByHeader: false,
    cacheComponents: true,
    partialPrefetching: true,
    allowedDevOrigins,
    // CI builds only gate the PR; Vercel builds keep source maps for Sentry and stack traces.
    enablePrerenderSourceMaps: !githubActions,
    compiler: {
      removeConsole:
        options.nodeEnv === "production"
          ? { exclude: ["error", "warn"] }
          : false,
    },
    headers(): ReturnType<NonNullable<NextConfig["headers"]>> {
      return Promise.resolve([
        { source: "/(.*)", headers: documentSecurityHeaders },
      ]);
    },
    experimental: {
      useOffline: true,
      globalNotFound: true,
      requestInsights: true,
      authInterrupts: true,
      // `permdock/next` taints the instance and options when React exposes `taintObjectReference`.
      taint: true,
      typedEnv: true,
      // Type-checks page and layout props and return values.
      strictRouteTypes: true,
      turbopackRustReactCompiler: true,
      serverComponentsHmrCancellation: true,
      exposeTestingApiInProductionBuild: options.exposeTestingApi,
      // GitHub runners start without `.next/cache`, and the persistent cache has hung parallel builds there.
      turbopackFileSystemCacheForBuild: !githubActions,
      serverSourceMaps: !githubActions,
      // CI builds are never deployed, so library source maps only cost time and memory there.
      turbopackInputSourceMaps: !githubActions,
      // Collects unreachable work from memory and the dev cache; roots age out after one day instead of three.
      turbopackGc: { rootTtlMs: 24 * 60 * 60 * 1000 },
      // Dev only: `auto` evicts under OS memory pressure alone, so a long session keeps its whole
      // compiled graph. `full` drops it after every cache snapshot and reloads it from disk on demand.
      turbopackMemoryEviction: "full",
      // A new git worktree starts from the main checkout's Turbopack cache.
      turbopackSeedCacheFromWorktree: true,
    },
    typescript: { ignoreBuildErrors: true },
  };
}

export type SentryBuildEnv = {
  readonly VERCEL_ENV?: "development" | "preview" | "production" | undefined;
  readonly SENTRY_ORG?: string | undefined;
  readonly SENTRY_PROJECT?: string | undefined;
  readonly SENTRY_AUTH_TOKEN?: string | undefined;
};

/**
 * `withSentryConfig` build options from the app's `env.ts`: source maps upload
 * only from Vercel production builds.
 */
export function sentryBuildOptions(env: SentryBuildEnv): {
  readonly org?: string;
  readonly project?: string;
  readonly authToken?: string;
  readonly silent: boolean;
  readonly telemetry: false;
  readonly sourcemaps: { readonly disable: boolean };
  readonly release: { readonly create: boolean };
} {
  const upload = env.VERCEL_ENV === "production";
  return {
    ...(env.SENTRY_ORG === undefined ? {} : { org: env.SENTRY_ORG }),
    ...(env.SENTRY_PROJECT === undefined
      ? {}
      : { project: env.SENTRY_PROJECT }),
    ...(env.SENTRY_AUTH_TOKEN === undefined
      ? {}
      : { authToken: env.SENTRY_AUTH_TOKEN }),
    silent: process.env["CI"] === undefined,
    telemetry: false,
    sourcemaps: { disable: !upload },
    release: { create: upload },
  };
}
