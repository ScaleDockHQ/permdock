import { createClient } from "@supabase/supabase-js";
import { definePermDock } from "permdock/supabase";

import type { Database } from "./database.types.ts";

import { policy } from "./policy.ts";

/** The project URL and keys, from `supabase status` locally or the dashboard. */
export type SupabaseEnv = {
  readonly url: string;
  readonly publishableKey: string;
  readonly secretKey: string;
};

const noSession = {
  auth: { persistSession: false, autoRefreshToken: false },
} as const;

/**
 * A server-side client with the secret key: it reads the hook's wrappers and
 * writes `app_metadata`.
 */
export function adminClient(env: SupabaseEnv) {
  return createClient<Database>(env.url, env.secretKey, noSession);
}

/**
 * The PermDock definition for this app. `api` matches `supabase.hook.api` in
 * permdock.config.ts, so the default sources read `public.permdock_subject_for`
 * and `public.permdock_authz_version_for`, which PostgREST exposes.
 */
export function permdockFor(env: SupabaseEnv) {
  return definePermDock(policy, {
    client: () => adminClient(env),
    api: { schema: "public" },
  });
}

export type AppPermDock = ReturnType<typeof permdockFor>;
