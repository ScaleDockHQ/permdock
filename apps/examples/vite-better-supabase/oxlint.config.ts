import { defineConfig } from "oxlint";

// @boundaries-ignore the shared lint config lives at the repository root
import {
  core,
  example,
  ignorePatterns,
  react,
} from "../../../oxlint.config.ts";

export default defineConfig({
  extends: [core, react, example],
  // `better-supabase gen` writes these.
  ignorePatterns: [
    ...ignorePatterns,
    "src/supabase/{generated*,database.types.ts}",
    "src/supabase/tables/**",
  ],
});
