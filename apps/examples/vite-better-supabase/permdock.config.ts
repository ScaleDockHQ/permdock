import { defineConfig } from "permdock/cli";
import { rls } from "permdock/cli/plugins/rls";

export default defineConfig({
  permissions: "./src/permissions.ts",
  policy: "./src/policy.ts",
  plugins: [
    rls({
      target: "sql",
      split: ["helpers", "seeds", "indexes", "policies", "hook"],
    }),
  ],
  rls: {
    authorize: "database",
    seeds: "view",
    scopeTypes: { world: "uuid" },
    tables: {
      world: "worlds",
      class: "classes",
      lesson: "lessons",
      progress: "mission_results",
    },
    actions: { play: "select" },
    // One session works in several worlds, so no token claim narrows the helpers.
    tenants: "all",
    memberships: {
      scopes: {
        world: {
          table: "world_members",
          user: "user_id",
          role: "role",
          columns: { world: "world_id" },
        },
      },
      resource: {
        class: {
          table: "class_teachers",
          id: "class_id",
          user: "user_id",
          role: "role",
        },
      },
    },
    assignments: {
      tables: [
        {
          table: "world_join_links",
          scope: "world",
          id: "world_id",
          role: "role",
        },
      ],
    },
  },
  supabase: { hook: {} },
});
