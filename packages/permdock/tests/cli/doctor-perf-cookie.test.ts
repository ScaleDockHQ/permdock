import { MAX_CHUNK_SIZE, createChunks, stringToBase64URL } from "@supabase/ssr";
import { describe, expect, it } from "vitest";

import {
  COOKIE_CHUNK_CHARS,
  cookieChunks,
  sessionCookieChars,
} from "../../src/cli/doctor/perf-token.ts";

// PD110 estimates the session cookie @supabase/ssr writes instead of importing
// it, because the doctor must run without @supabase/ssr installed. These checks
// hold the estimate to the real chunker, so an ssr release that changes the
// chunk size, the base64- prefix or the encoding fails here.

/**
 * A tokens-only session around a token of `length` characters, with the 134
 * bytes of other fields the estimate assumes.
 */
function sessionCookie(length: number): string {
  const session = {
    access_token: "x".repeat(length),
    token_type: "bearer",
    expires_in: 3600,
    expires_at: 1_765_200_000,
    refresh_token: "r".repeat(20),
    user: null,
  };
  return `base64-${stringToBase64URL(JSON.stringify(session))}`;
}

describe("PD110 cookie estimate against @supabase/ssr", () => {
  it("uses the chunk size @supabase/ssr splits at", () => {
    expect(COOKIE_CHUNK_CHARS).toBe(MAX_CHUNK_SIZE);
  });

  it("models a session with 134 bytes besides the token", () => {
    expect(sessionCookie(0).length).toBe(sessionCookieChars(0) - 1);
  });

  it("estimates the cookie length within the base64 padding", () => {
    for (let length = 500; length <= 12_000; length += 250) {
      const real = sessionCookie(length).length;
      const estimate = sessionCookieChars(length);
      expect(estimate - real).toBeGreaterThanOrEqual(0);
      expect(estimate - real).toBeLessThanOrEqual(3);
    }
  });

  it("counts the chunks createChunks writes", () => {
    for (let length = 500; length <= 12_000; length += 250) {
      const chunks = createChunks("sb-ref-auth-token", sessionCookie(length));
      expect(cookieChunks(length), `token of ${String(length)}`).toBe(
        chunks.length,
      );
    }
  });
});
