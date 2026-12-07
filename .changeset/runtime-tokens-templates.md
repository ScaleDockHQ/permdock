---
"permdock": patch
---

Token verification, PostgREST version reads, scaffolds, the advisors call and `generate --check`.

- `joseTokenVerifier` from `permdock/jwt` imports each JWKS key once per fetched key list instead of on every verification. An ES256 verification costs 79 to 87 µs of CPU, down from 122 to 135 µs.
- `postgrestSources` turns the combined `authz_versions_for` read off only when PostgREST answers `PGRST202`, the code for a function it cannot find, or when the answer has another shape. A timeout or another error falls back to the single reads for that batch alone, and a combined answer whose versions are null counts as an answer. `SupabaseRpcResult.error` gains an optional `code`.
- The Supabase scaffolds from `permdock init` build one server client for token checks instead of one per request, and every server `createClient` sets `autoRefreshToken: false`, `persistSession: false` and `detectSessionInUrl: false`, so no client keeps a refresh timer.
- `permdock rls verify --advisors` calls `supabase db advisors` with no target flag for the local stack and `--remote=<url>` for a database, instead of the deprecated `--local` and `--db-url` that Supabase CLI v4 removes.
- `permdock generate --check` and `--dry-run` no longer write `hook.sql`, the extra hook files or `permdock.manifest.json` from the `supabase()` and `supabaseHook()` plugins. Those files now appear in the drift report, and a stale hook makes `--check` exit 1.
- The docs no longer promise that the client retries a request refused with `PT401`. They show the single refresh and retry an app writes itself, and they recommend against exposing `pg_graphql` with PermDock policies.
