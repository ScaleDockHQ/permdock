---
"permdock": minor
---

`permdock/cli` stages generation outputs atomically through a unified plugin task graph, tracks generated files in `.permdock/generate-manifest.json`, splits declarative SQL from upgrade statements with localized per-table layouts and per-table ownership, checks SQL with `@supabase/pg-parser`, and adds `betterSupabaseGenerator` for `better-supabase` generator API v3. `permdock/rls` adds opt-in `fieldsColumn` row-level field decisions and fixes generated index collisions; `permdock/better-supabase` adds `eveSubscriptionAuthorization` and Connect event permission helpers; `permdock/jwt` adds Vercel Passport cookie helpers.
