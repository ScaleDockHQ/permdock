import { createSupabase } from "better-supabase";
import { createClient } from "better-supabase/client";

import { schema } from "./generated-schema.ts";

/** The browser holds the publishable key only; row security decides. */
export const bsb = createClient(createSupabase(schema), {
  env: {
    url: import.meta.env.VITE_SUPABASE_URL,
    publishableKey: import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY,
  },
});
