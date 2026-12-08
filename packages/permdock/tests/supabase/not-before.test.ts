import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  subjectFromSupabase,
  subjectFromSupabaseClient,
} from "../../src/supabase/index.ts";

/**
 * `auth.getClaims()` checks `exp` and the signature, not `nbf`. The subject
 * refuses a token that is not valid yet, with the 5 s clock tolerance of
 * `permdock/jwt`.
 */

const NOW = 1_800_000_000;

const claims = (extra: Record<string, unknown>) => ({
  sub: "u1",
  role: "authenticated",
  aud: "authenticated",
  iat: NOW - 10,
  exp: NOW + 3600,
  ...extra,
});

describe("subjectFromSupabase and nbf", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW * 1000);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("is anonymous for a token whose nbf is a minute ahead", () => {
    expect(subjectFromSupabase(claims({ nbf: NOW + 60 })).principal).toBeNull();
  });

  it("is anonymous for a token whose nbf is 6 s ahead", () => {
    expect(subjectFromSupabase(claims({ nbf: NOW + 6 })).principal).toBeNull();
  });

  it("accepts an nbf within the 5 s clock tolerance", () => {
    expect(subjectFromSupabase(claims({ nbf: NOW + 5 })).principal?.id).toBe(
      "u1",
    );
  });

  it("accepts an nbf in the past and a token without nbf", () => {
    expect(subjectFromSupabase(claims({ nbf: NOW - 10 })).principal?.id).toBe(
      "u1",
    );
    expect(subjectFromSupabase(claims({})).principal?.id).toBe("u1");
  });

  it("is anonymous for an nbf that is not a number", () => {
    expect(
      subjectFromSupabase(claims({ nbf: String(NOW - 10) })).principal,
    ).toBeNull();
  });

  it("is anonymous through getClaims() for a token that is not valid yet", async () => {
    const client = {
      auth: {
        getClaims: async () => ({
          data: { claims: claims({ nbf: NOW + 60 }) },
          error: null,
        }),
      },
    };
    const subject = await subjectFromSupabaseClient(client);
    expect(subject.principal).toBeNull();
  });
});
