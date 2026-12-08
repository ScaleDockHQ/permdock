import type { PostgrestError, SupabaseClient } from "@supabase/supabase-js";

import { describe, expectTypeOf, it } from "vitest";

import type {
  SupabaseAdminAuthClient,
  SupabaseRpcClient,
  SupabaseRpcResult,
} from "../../src/supabase/index.ts";

// permdock/supabase keeps structural client types so it does not depend on
// supabase-js (supabase/supabase-js#2902 and #2949, comment in
// src/supabase/postgrest.ts). These checks hold the shapes to the official
// exports, so a supabase-js release that breaks them fails here.
describe("structural types against the official supabase-js exports", () => {
  it("accepts a PostgrestError as the rpc error, code included", () => {
    expectTypeOf<PostgrestError>().toExtend<
      NonNullable<SupabaseRpcResult["error"]>
    >();
    expectTypeOf<PostgrestError["code"]>().toExtend<
      NonNullable<NonNullable<SupabaseRpcResult["error"]>["code"]>
    >();
  });

  it("accepts a supabase-js client as the rpc client", () => {
    expectTypeOf<SupabaseClient>().toExtend<SupabaseRpcClient>();
  });

  it("accepts a supabase-js client as the admin auth client", () => {
    expectTypeOf<SupabaseClient>().toExtend<SupabaseAdminAuthClient>();
  });
});
