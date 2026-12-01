import provider from "../assignments-provider/permdock.config.ts";

/** The assignments provider with `supabase.hook.staleTokens: 'refuse'`. */
export default {
  ...provider,
  supabase: { hook: { ...provider.supabase.hook, staleTokens: "refuse" } },
};
