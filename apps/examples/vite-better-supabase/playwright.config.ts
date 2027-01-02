import { defineConfig } from "@playwright/test";

const baseURL = "http://127.0.0.1:3491";

/**
 * Runs against the local stack (`pnpm supabase:start`) and a production build,
 * because only a build splits the PermDock chunk off the sign-in page.
 */
export default defineConfig({
  testDir: "tests/e2e",
  testMatch: "*.e2e.ts",
  forbidOnly: "CI" in process.env,
  reporter: "list",
  timeout: 60_000,
  expect: { timeout: 15_000 },
  use: { baseURL, browserName: "chromium" },
  webServer: {
    command: "node scripts/stack.ts vite build && vite preview",
    url: `${baseURL}/health`,
    reuseExistingServer: false,
    timeout: 120_000,
  },
});
