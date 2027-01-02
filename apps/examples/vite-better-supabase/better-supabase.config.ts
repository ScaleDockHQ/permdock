import { defineConfig } from "better-supabase/config";
import { readFileSync } from "node:fs";
import { authorizationProvider } from "permdock/better-supabase";

const read = (file: string): string =>
  readFileSync(new URL(file, import.meta.url), "utf8");

export default defineConfig({
  gen: { casing: "snake", file: "src/supabase/generated.ts" },
  auth: {
    authorization: authorizationProvider({
      manifest: read("permdock.manifest.json"),
      catalog: read("permissions.catalog.json"),
    }),
  },
  database: {
    expose: {
      worlds: ["select", "update", "delete"],
      world_members: ["select", "update", "delete"],
      classes: ["select"],
      class_teachers: ["select"],
      class_pupils: ["select"],
      lessons: ["select", "insert", "update"],
      mission_results: ["select", "insert"],
    },
  },
  blocks: [],
});
