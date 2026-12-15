import type { JwtClaims, TokenVerifier } from "../core/interfaces.ts";
import type { VerifyIdTokenResult } from "./id-token.ts";

import { compact } from "../core/compact.ts";

/** What an ID token is held to, apart from how its verifier finds keys. */
export type IdTokenExpectations = {
  readonly issuer: string;
  readonly clientId: string;
  readonly nonce?: string;
  readonly clockTolerance?: number;
};

/**
 * `true` when a verified token is not an OpenID Connect ID token for one of
 * `clients`.
 */
export function idTokenMismatch(
  claims: JwtClaims,
  headerTyp: string | undefined,
  clients: string | readonly string[] | undefined,
): boolean {
  const typ = headerTyp?.toLowerCase();
  if (typ !== undefined && typ !== "jwt" && typ !== "application/jwt") {
    return true;
  }
  // OpenID Connect Core section 2 requires iat; section 3.1.3.7 points 4
  // and 5 require azp with several audiences and a client id when present.
  if (typeof claims.iat !== "number") {
    return true;
  }
  const aud = claims.aud;
  const audiences = Array.isArray(aud) ? aud : aud === undefined ? [] : [aud];
  const expected: readonly string[] =
    clients === undefined
      ? []
      : typeof clients === "string"
        ? [clients]
        : clients;
  const azp = claims["azp"];
  if (azp === undefined) {
    return audiences.length > 1;
  }
  return typeof azp !== "string" || !expected.includes(azp);
}

/**
 * The relying-party checks of `verifyIdToken` over a verifier the caller owns.
 * It lives apart so an entry that takes a `TokenVerifier` does not load the
 * jose one. Never throws.
 */
export async function checkIdToken(
  token: string,
  options: IdTokenExpectations & { readonly verifier: TokenVerifier },
): Promise<VerifyIdTokenResult> {
  let verified: Awaited<ReturnType<TokenVerifier["verify"]>>;
  try {
    verified = await options.verifier.verify(
      token,
      compact({
        issuer: options.issuer,
        audience: options.clientId,
        clockTolerance: options.clockTolerance,
      }),
    );
  } catch {
    return { ok: false, cause: "invalid-signature" };
  }
  if (!verified.ok) {
    return { ok: false, cause: verified.cause };
  }
  const { claims, header } = verified;
  if (idTokenMismatch(claims, header.typ, options.clientId)) {
    return { ok: false, cause: "wrong-token-type" };
  }
  const { iss, sub, iat } = claims;
  if (iss !== options.issuer) {
    return { ok: false, cause: "wrong-issuer" };
  }
  if (typeof sub !== "string" || sub === "" || typeof iat !== "number") {
    return { ok: false, cause: "malformed" };
  }
  if (options.nonce !== undefined && claims["nonce"] !== options.nonce) {
    return { ok: false, cause: "nonce-mismatch" };
  }
  return { ok: true, claims: { ...claims, iss, sub, iat }, header };
}
