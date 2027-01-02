import { defineConfig } from "@playwright/test";

import { browserEnv } from "./scripts/stack.ts";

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
    command: "vite build && vite preview",
    url: `${baseURL}/health`,
    env: Object.fromEntries(
      Object.entries(browserEnv()).filter(
        (entry): entry is [string, string] => entry[1] !== undefined,
      ),
    ),
    reuseExistingServer: false,
    timeout: 120_000,
  },
});
