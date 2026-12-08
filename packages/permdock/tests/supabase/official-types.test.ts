import type { AuthMode, JWTClaims } from "@supabase/server";
import type { PostgresApi } from "@supabase/server/middleware/postgres";
import type {
  AMRMethod,
  JwtPayload,
  PostgrestError,
  SupabaseClient,
} from "@supabase/supabase-js";

import { createServerClient } from "@supabase/ssr";
import { describe, expect, expectTypeOf, it } from "vitest";

import type {
  SupabaseAdminAuthClient,
  SupabaseClaimsClient,
  SupabasePostgres,
  SupabaseRpcClient,
  SupabaseRpcResult,
} from "../../src/supabase/index.ts";
import type { SupabaseJwtClaims } from "../../src/supabase/middleware.ts";

import { SUPABASE_AMR } from "../../src/supabase/index.ts";
import { REGISTERED_CLAIMS } from "../../src/supabase/subject.ts";

// permdock/supabase keeps structural client types so it does not depend on
// supabase-js (supabase/supabase-js#2902 and #2949, comment in
// src/supabase/postgrest.ts). These checks hold the shapes to the official
// exports, so a release of supabase-js, @supabase/server or @supabase/ssr that
// breaks them fails here. Decision 0097 lists the packages pinned this way.

/** The named keys of a type, without its index signature. */
type KnownKeys<T> = keyof {
  [
    K in keyof T as string extends K ? never : number extends K ? never : K
  ]: T[K];
};

/** The literal members of an open union such as `"a" | (string & {})`. */
type Literals<T> = T extends string ? (string extends T ? never : T) : never;

// supabase/auth at 0c8e2523 (internal/models/factor.go AuthenticationMethod.String
// and every AddClaimToSession call) writes "totp" for a TOTP MFA step. Only Auth
// v2.19.0 and v2.19.1 (October 2022) wrote "mfa/totp"; auth-js still lists it.
type NotWrittenByAuth = "mfa/totp";
// Methods that reach the amr claim and that auth-js 2.120 does not list:
// supabase/supabase-js#3046, fixed by supabase/supabase-js#3047.
type MissingFromAuthJs =
  | "passkey"
  | "recovery"
  | "email/signup"
  | "email_change";

describe("structural types against the official Supabase exports", () => {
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

  it("accepts supabase-js and @supabase/ssr clients as the claims client", () => {
    expectTypeOf<SupabaseClient>().toExtend<SupabaseClaimsClient>();
    // Typed through a call that is never made, so the getAll and setAll
    // overload is the one checked.
    const serverClient = () =>
      createServerClient("http://localhost", "key", {
        cookies: { getAll: () => [], setAll: () => undefined },
      });
    expectTypeOf<
      ReturnType<typeof serverClient>
    >().toExtend<SupabaseClaimsClient>();
  });

  it("accepts the @supabase/server JWTClaims as the middleware claims", () => {
    expectTypeOf<JWTClaims>().toExtend<SupabaseJwtClaims>();
    expectTypeOf<Pick<JWTClaims, KnownKeys<JWTClaims>>>().toExtend<
      Pick<SupabaseJwtClaims, KnownKeys<SupabaseJwtClaims>>
    >();
  });

  it("accepts the @supabase/server PostgresApi as the postgres client", () => {
    expectTypeOf<PostgresApi>().toExtend<SupabasePostgres>();
  });

  it("keeps the secret auth mode that secretKeys matches", () => {
    expectTypeOf<"secret">().toExtend<AuthMode>();
    expectTypeOf<"user">().toExtend<AuthMode>();
  });

  it("reserves every claim auth-js types on the access token", () => {
    const issued = {
      iss: true,
      sub: true,
      aud: true,
      exp: true,
      iat: true,
      role: true,
      aal: true,
      session_id: true,
      email: true,
      phone: true,
      is_anonymous: true,
      jti: true,
      nbf: true,
      app_metadata: true,
      user_metadata: true,
      amr: true,
      ref: true,
    } as const satisfies Record<KnownKeys<JwtPayload>, true>;
    expectTypeOf<keyof typeof issued>().toEqualTypeOf<KnownKeys<JwtPayload>>();
    const missing = Object.keys(issued).filter(
      (claim) => !REGISTERED_CLAIMS.has(claim),
    );
    expect(missing).toStrictEqual([]);
  });

  it("names the amr methods auth-js lists, apart from the documented gaps", () => {
    type Ours = (typeof SUPABASE_AMR)[keyof typeof SUPABASE_AMR];
    expectTypeOf<Exclude<Ours, MissingFromAuthJs>>().toEqualTypeOf<
      Exclude<Literals<AMRMethod>, NotWrittenByAuth>
    >();
    const methods = Object.values(SUPABASE_AMR);
    expect(methods).not.toContain("mfa/totp");
    // Auth never writes these into amr: invite has no flow state, and
    // token_refresh only reaches the custom access token hook.
    expect(methods).not.toContain("invite");
    expect(methods).not.toContain("token_refresh");
    for (const method of [
      "passkey",
      "recovery",
      "email/signup",
      "email_change",
    ] as const) {
      expect(methods).toContain(method);
    }
  });
});
