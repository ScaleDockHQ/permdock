import type {
  JwtClaims,
  TokenVerifier,
  VerificationFailure,
  VerifiedToken,
} from "../core/interfaces.ts";
import type { JoseModule } from "./load-jose.ts";
import type {
  JoseTokenVerifier,
  JoseTokenVerifierOptions,
  JwtAlgorithm,
} from "./types.ts";

import { compact } from "../core/compact.ts";
import { createKeyCache } from "./cache.ts";
import {
  assertVerifierConfig,
  fail,
  isSecretJwks,
  issuerFromDiscovery,
  resolveAlgorithms,
  resolveClockTolerance,
  secretBytes,
} from "./config.ts";
import { decryptWithKeys } from "./decrypt.ts";
import { decodeHeader, isJwe, normalizeTyp, unknownCrit } from "./header.ts";
import { keyFitsAlgorithm } from "./jwk.ts";
import { loadJose } from "./load-jose.ts";
import { tokenMemo } from "./memo.ts";

const ACCESS_TYPS: ReadonlySet<string> = new Set(["at+jwt", "jwt"]);
const FAPI2_TYPS: ReadonlySet<string> = new Set(["at+jwt"]);

function algorithmAllowed(
  alg: string,
  allowed: readonly JwtAlgorithm[],
  key: Record<string, unknown> | undefined,
): boolean {
  if (alg === "EdDSA") {
    return (
      allowed.includes("Ed25519") &&
      key?.["kty"] === "OKP" &&
      key["crv"] === "Ed25519"
    );
  }
  if (
    key !== undefined &&
    (!keyFitsAlgorithm(key, alg) || (key["kty"] === "AKP" && "priv" in key))
  ) {
    return false;
  }
  // SAFETY: includes() only compares values; a header alg outside JwtAlgorithm is not found.
  return allowed.includes(alg as JwtAlgorithm);
}

function findKey(
  keys: readonly Record<string, unknown>[],
  kid: string | undefined,
  profile: JoseTokenVerifierOptions["profile"],
): Record<string, unknown> | undefined {
  const usable = keys.filter((key) => !skipUndersized(key, profile));
  if (kid === undefined) {
    return usable.length === 1 ? usable[0] : undefined;
  }
  return usable.find((key) => key["kid"] === kid);
}

function skipUndersized(
  key: Record<string, unknown>,
  profile: JoseTokenVerifierOptions["profile"],
): boolean {
  if (profile !== "fapi2") {
    return false;
  }
  if (key["kty"] === "RSA" && typeof key["n"] === "string") {
    const bits = Math.floor((key["n"].length * 6) / 8) * 8;
    return bits < 2048;
  }
  if (key["kty"] === "EC" && key["crv"] === "P-192") {
    return true;
  }
  return false;
}

function typAccepted(
  headerTyp: string | undefined,
  expected: string | readonly string[] | undefined,
  profile: JoseTokenVerifierOptions["profile"],
): boolean {
  const seen = normalizeTyp(headerTyp);
  if (expected !== undefined) {
    const list = typeof expected === "string" ? [expected] : expected;
    return list.some((item) => normalizeTyp(item) === seen);
  }
  if (profile === "fapi2") {
    return seen !== undefined && FAPI2_TYPS.has(seen.toLowerCase());
  }
  if (seen === undefined) {
    return true;
  }
  return ACCESS_TYPS.has(seen.toLowerCase());
}

/**
 * The time claim a token must carry. `exp`, except for the types whose
 * specification makes it optional: a SET (RFC 8417 section 2.2), a Key Binding
 * JWT (RFC 9901 section 4.3) and a Status List Token carry `iat`, and an SD-JWT
 * VC may have neither. The caller asked for that `typ`, or it was refused.
 */
const REQUIRED_CLAIMS: ReadonlyMap<string | undefined, readonly string[]> =
  new Map([
    ["secevent+jwt", ["iat"]],
    ["kb+jwt", ["iat"]],
    ["statuslist+jwt", ["iat"]],
    ["dc+sd-jwt", []],
  ]);

function mapJoseCause(error: unknown): VerificationFailure["cause"] {
  if (typeof error !== "object" || error === null || !("code" in error)) {
    return "invalid-signature";
  }
  const code = String(error.code);
  if (code === "ERR_JWT_EXPIRED") {
    return "expired";
  }
  if (code === "ERR_JWKS_NO_MATCHING_KEY") {
    return "unknown-kid";
  }
  if (
    code === "ERR_JOSE_ALG_NOT_ALLOWED" ||
    code === "ERR_JWS_ALG_NOT_ALLOWED"
  ) {
    return "alg-not-allowed";
  }
  if (code === "ERR_JWE_INVALID" || code === "ERR_JWE_NOT_SUPPORTED") {
    return "encrypted-token";
  }
  if (code === "ERR_JWT_CLAIM_VALIDATION_FAILED") {
    // SAFETY: jose's JWTClaimValidationFailed, identified by this code, carries a string claim.
    const claim = (error as { readonly claim?: string }).claim;
    if (claim === "aud") {
      return "wrong-audience";
    }
    if (claim === "iss") {
      return "wrong-issuer";
    }
    if (claim === "nbf" || claim === "iat") {
      return "not-yet-valid";
    }
    if (claim === "typ") {
      return "wrong-token-type";
    }
    return "malformed";
  }
  if (code === "ERR_JWS_INVALID" || code === "ERR_JWT_INVALID") {
    return "malformed";
  }
  return "invalid-signature";
}

export function joseTokenVerifier(
  options: JoseTokenVerifierOptions,
): JoseTokenVerifier {
  assertVerifierConfig(options);
  const algorithms = resolveAlgorithms(options);
  const cache = createKeyCache(options);
  // One jose key set per fetched key list, so each JWK is imported to a
  // CryptoKey once per `kid` and algorithm instead of on every verification.
  // Keyed weakly on the list the key cache holds: a refetch or purge replaces
  // the list, and the old set is collected with it.
  const keySets = new WeakMap<
    readonly Record<string, unknown>[],
    ReturnType<JoseModule["createLocalJWKSet"]>
  >();
  const memo =
    options.memo === undefined || options.memo === false
      ? undefined
      : tokenMemo(options.memo === true ? {} : options.memo);
  let latestKeys: readonly Record<string, unknown>[] | undefined;
  const keySetFor = (
    jose: JoseModule,
    keys: readonly Record<string, unknown>[],
  ): ReturnType<JoseModule["createLocalJWKSet"]> => {
    const cached = keySets.get(keys);
    if (cached !== undefined) {
      return cached;
    }
    // A token verified under the previous key list may name a removed key.
    if (latestKeys !== undefined) {
      memo?.clear();
    }
    latestKeys = keys;
    // SAFETY: keys is the configured or fetched JWKS key list; jose validates each JWK as it imports it.
    const created = jose.createLocalJWKSet({ keys: keys as never });
    keySets.set(keys, created);
    return created;
  };
  const issuer =
    options.issuer ??
    (options.discovery === undefined
      ? undefined
      : issuerFromDiscovery(options.discovery));

  const verifyInner = async (
    token: string,
    expectations: Parameters<TokenVerifier["verify"]>[1],
    keys: readonly Record<string, unknown>[] | Uint8Array,
    header: ReturnType<typeof decodeHeader>,
  ): Promise<VerifiedToken | VerificationFailure> => {
    const jose = await loadJose();
    const alg = header?.alg ?? "";
    const key =
      keys instanceof Uint8Array
        ? undefined
        : findKey(keys, header?.kid, options.profile);
    if (!algorithmAllowed(alg, algorithms, key)) {
      return fail("alg-not-allowed");
    }
    const expectedTyp = expectations.typ ?? options.typ;
    if (!typAccepted(header?.typ, expectedTyp, options.profile)) {
      return fail("wrong-token-type");
    }
    const verifyAlgs = algorithms.includes("Ed25519")
      ? [...algorithms, "EdDSA"]
      : [...algorithms];
    try {
      const getKey = keys instanceof Uint8Array ? keys : keySetFor(jose, keys);
      const result = await jose.jwtVerify(
        token,
        getKey,
        compact({
          algorithms: verifyAlgs,
          issuer: expectations.issuer ?? issuer,
          audience: expectations.audience ?? options.audience,
          clockTolerance: resolveClockTolerance(
            options,
            expectations.clockTolerance,
          ),
          requiredClaims: [
            ...(REQUIRED_CLAIMS.get(normalizeTyp(header?.typ)) ?? ["exp"]),
          ],
        }),
      );
      // SAFETY: jwtVerify returns the verified JSON payload; JwtClaims types each claim optionally.
      const claims = result.payload as JwtClaims;
      return {
        ok: true,
        claims,
        header: compact({
          alg: String(result.protectedHeader.alg ?? alg),
          kid:
            typeof result.protectedHeader.kid === "string"
              ? result.protectedHeader.kid
              : header?.kid,
          typ:
            typeof result.protectedHeader.typ === "string"
              ? result.protectedHeader.typ
              : header?.typ,
        }),
      };
    } catch (error) {
      return fail(mapJoseCause(error));
    }
  };

  const decryptNested = async (
    token: string,
  ): Promise<
    { readonly ok: true; readonly jwt: string } | VerificationFailure
  > => {
    if (options.decryptionKeys === undefined) {
      return fail("encrypted-token");
    }
    const header = decodeHeader(token);
    if (
      header?.zip !== undefined ||
      header?.alg === "RSA1_5" ||
      header?.cty === undefined ||
      normalizeTyp(header.cty) !== "jwt"
    ) {
      return fail("encrypted-token");
    }
    const jose = await loadJose();
    const jwt = await decryptWithKeys(jose, token, header, options);
    return jwt === undefined ? fail("encrypted-token") : { ok: true, jwt };
  };

  return {
    purgeKeys(): void {
      cache.purge();
      memo?.clear();
    },
    verify(
      token: string,
      expectations: Parameters<TokenVerifier["verify"]>[1] = {},
    ): Promise<VerifiedToken | VerificationFailure> {
      return memo === undefined
        ? verifyToken(token, expectations)
        : memo.verify(token, expectations, () =>
            verifyToken(token, expectations),
          );
    },
  };

  async function verifyToken(
    token: string,
    expectations: Parameters<TokenVerifier["verify"]>[1],
  ): Promise<VerifiedToken | VerificationFailure> {
    try {
      if (typeof token !== "string" || token.length === 0) {
        return fail("malformed");
      }
      let jwt = token;
      if (isJwe(token)) {
        const decrypted = await decryptNested(token);
        if (!decrypted.ok) {
          return decrypted;
        }
        jwt = decrypted.jwt;
      }
      const header = decodeHeader(jwt);
      if (header === undefined) {
        return fail("malformed");
      }
      if (header.alg === "none") {
        return fail("alg-none");
      }
      if (unknownCrit(header)) {
        return fail("malformed");
      }
      if (options.jwks !== undefined && isSecretJwks(options.jwks)) {
        const hsAllowed = algorithms.includes("HS256");
        if (!hsAllowed || header.alg !== "HS256") {
          return fail("alg-not-allowed");
        }
        return await verifyInner(
          jwt,
          expectations,
          secretBytes(options.jwks.secret),
          header,
        );
      }
      let resolved = await cache.resolveJwks();
      if (!resolved.ok) {
        return fail(resolved.cause);
      }
      let key = findKey(resolved.jwks.keys, header.kid, options.profile);
      if (key === undefined && header.kid !== undefined) {
        resolved = await cache.refetchJwks();
        if (!resolved.ok) {
          return fail(resolved.cause);
        }
        key = findKey(resolved.jwks.keys, header.kid, options.profile);
      }
      if (key === undefined) {
        return fail("unknown-kid");
      }
      return await verifyInner(jwt, expectations, resolved.jwks.keys, header);
    } catch {
      return fail("malformed");
    }
  }
}
