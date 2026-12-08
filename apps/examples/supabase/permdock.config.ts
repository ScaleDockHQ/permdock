import { defineConfig } from "permdock/cli";
import { supabase } from "permdock/cli/plugins/supabase";
import { junctionMembershipSource, supabaseRls } from "permdock/supabase";

export default defineConfig({
  permissions: "./src/permissions.ts",
  policy: "./src/policy.ts",
  // Another package of this repository uses better-supabase; this project does not.
  betterSupabase: { enabled: false },
  rls: {
    ...supabaseRls({
      memberships: {
        table: "organization_members",
        tenant: "organization_id",
        user: "user_id",
        role: "role",
      },
    }),
    scopeTypes: { tenant: "uuid" },
    tables: { project: "projects" },
    split: ["helpers", "seeds", "indexes", "policies", "hook"],
  },
  supabase: {
    hook: {
      memberships: [
        junctionMembershipSource({
          table: "organization_members",
          scope: "organization",
          roles: "role",
        }),
      ],
      // Wrappers in `public`, which PostgREST exposes, for postgrestSources.
      api: { schema: "public" },
    },
  },
  plugins: [supabase({ seeds: { out: "supabase/migrations/" } })],
});
