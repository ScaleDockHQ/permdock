import { SignJWT, exportJWK, generateKeyPair, importJWK } from "jose";
import { beforeAll, describe, expect, it } from "vitest";

import type { MlDsaAlgorithm } from "../../src/jwt/types.ts";

import { joseTokenSigner } from "../../src/jwt/signer.ts";
import { joseTokenVerifier } from "../../src/jwt/verifier.ts";

type Jwk = Record<string, unknown>;

const ISSUER = "https://login.example.com";
const AUDIENCE = "https://api.example.com";
const TYP = "vnd.permdock.snapshot+jwt";

describe("ML-DSA keys (RFC 9964)", () => {
  let privateJwk: Jwk;
  let publicJwk: Jwk;

  beforeAll(async () => {
    const pair = await generateKeyPair("ML-DSA-44", { extractable: true });
    privateJwk = { ...(await exportJWK(pair.privateKey)), kid: "pq" };
    publicJwk = { ...(await exportJWK(pair.publicKey)), kid: "pq" };
  });

  const signed = (): Promise<string> =>
    joseTokenSigner({
      key: privateJwk,
      alg: "ML-DSA-44",
      kid: "pq",
      issuer: ISSUER,
      audience: AUDIENCE,
    }).sign({ sub: "u_1" }, { typ: TYP });

  const causeFor = async (
    key: Jwk,
    algorithms?: readonly MlDsaAlgorithm[],
  ): Promise<string> => {
    const result = await joseTokenVerifier({
      jwks: { keys: [key] },
      issuer: ISSUER,
      audience: AUDIENCE,
      ...(algorithms === undefined ? {} : { algorithms }),
    }).verify(await signed(), { typ: TYP });
    return result.ok ? "ok" : result.cause;
  };

  it("refuses ML-DSA unless the app lists it", async () => {
    expect(await causeFor(publicJwk)).toBe("alg-not-allowed");
    expect(await causeFor(publicJwk, ["ML-DSA-65"])).toBe("alg-not-allowed");
  });

  it("refuses a key that names another alg, or none", async () => {
    const { alg: _alg, ...unnamed } = publicJwk;
    expect(await causeFor(unnamed, ["ML-DSA-44"])).toBe("alg-not-allowed");
    expect(
      await causeFor({ ...publicJwk, alg: "ML-DSA-65" }, [
        "ML-DSA-44",
        "ML-DSA-65",
      ]),
    ).toBe("alg-not-allowed");
  });

  it("refuses a published key that carries the private seed", async () => {
    expect(await causeFor(privateJwk, ["ML-DSA-44"])).toBe("alg-not-allowed");
  });

  it("refuses an ES256 token whose kid names an ML-DSA key", async () => {
    const { privateKey } = await generateKeyPair("ES256");
    const token = await new SignJWT({ sub: "u_1" })
      .setProtectedHeader({ alg: "ES256", kid: "pq", typ: TYP })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setExpirationTime("1h")
      .sign(privateKey);
    const result = await joseTokenVerifier({
      jwks: { keys: [publicJwk] },
      algorithms: ["ES256", "ML-DSA-44"],
      issuer: ISSUER,
      audience: AUDIENCE,
    }).verify(token, { typ: TYP });
    expect(result).toMatchObject({ ok: false, cause: "alg-not-allowed" });
  });

  it("will not build a signer for a key bound to another alg", () => {
    const options = { kid: "pq", issuer: ISSUER, audience: AUDIENCE };
    expect(() =>
      joseTokenSigner({ ...options, key: privateJwk, alg: "ML-DSA-65" }),
    ).toThrow("does not fit this key");
    expect(() =>
      joseTokenSigner({ ...options, key: privateJwk, alg: "ES256" }),
    ).toThrow("does not fit this key");
    expect(() =>
      joseTokenSigner({
        ...options,
        key: { kty: "EC", crv: "P-256", x: "x", y: "y", d: "d" },
        alg: "ML-DSA-44",
      }),
    ).toThrow("does not fit this key");
  });

  it("publishes the public key without the seed", async () => {
    const signer = joseTokenSigner({
      key: privateJwk,
      alg: "ML-DSA-44",
      kid: "pq",
      issuer: ISSUER,
    });
    const jwks = await signer.jwks?.();
    expect(jwks?.keys[0]).toMatchObject({ kty: "AKP", alg: "ML-DSA-44" });
    expect(jwks?.keys[0]).not.toHaveProperty("priv");
  });

  it("verifies what the signer signs", async () => {
    expect(await causeFor(publicJwk, ["ML-DSA-44"])).toBe("ok");
  });

  it("refuses a signature by another ML-DSA key", async () => {
    const other = await generateKeyPair("ML-DSA-44", { extractable: true });
    const jwk = { ...(await exportJWK(other.publicKey)), kid: "pq" };
    await expect(importJWK(jwk, "ML-DSA-44")).resolves.toBeDefined();
    expect(await causeFor(jwk, ["ML-DSA-44"])).toBe("invalid-signature");
  });
});
