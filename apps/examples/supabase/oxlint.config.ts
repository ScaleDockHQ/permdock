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
  // `supabase gen types typescript --schema public` writes it.
  ignorePatterns: [...ignorePatterns, "src/database.types.ts"],
});
