import { SignJWT, exportJWK, generateKeyPair } from "jose";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import type { JoseTokenVerifierOptions } from "../../src/jwt/types.ts";

import { jwtSubjectResolver } from "../../src/jwt/subject.ts";
import { joseTokenVerifier } from "../../src/jwt/verifier.ts";
import { fakeFetch, json } from "../fakes/fetch.ts";

const ISSUER = "https://login.test";
const AUDIENCE = "https://api.test";
const NOW = 1_800_000_000;

type Pair = {
  readonly private: CryptoKey;
  readonly jwk: Record<string, unknown>;
};

let es: Pair;
let other: Pair;

async function pair(kid: string): Promise<Pair> {
  const keys = await generateKeyPair("ES256", { extractable: true });
  return {
    private: keys.privateKey,
    jwk: { ...(await exportJWK(keys.publicKey)), kid, alg: "ES256" },
  };
}

function sign(
  claims: Record<string, unknown> = {},
  options: {
    readonly exp?: number | null;
    readonly key?: Pair;
    readonly typ?: string;
  } = {},
): Promise<string> {
  const key = options.key ?? es;
  const jwt = new SignJWT({ sub: "u1", ...claims })
    .setProtectedHeader({
      alg: "ES256",
      kid: String(key.jwk["kid"]),
      typ: options.typ ?? "at+jwt",
    })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setIssuedAt(NOW - 10);
  if (options.exp !== null) {
    jwt.setExpirationTime(options.exp ?? NOW + 3600);
  }
  return jwt.sign(key.private);
}

function verifier(
  options: Partial<JoseTokenVerifierOptions> = {},
): ReturnType<typeof joseTokenVerifier> {
  return joseTokenVerifier({
    jwks: { keys: [es.jwk] },
    issuer: ISSUER,
    audience: AUDIENCE,
    ...options,
  });
}

/** Sets the clock `seconds` after `NOW`; only `Date` is faked. */
function at(seconds: number): void {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime((NOW + seconds) * 1000);
}

describe("joseTokenVerifier memo", () => {
  beforeAll(async () => {
    es = await pair("es-1");
    other = await pair("es-2");
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("is off by default: every call checks the signature", async () => {
    at(0);
    const check = vi.spyOn(globalThis.crypto.subtle, "verify");
    const verify = verifier();
    const token = await sign();
    const first = await verify.verify(token, {});
    const second = await verify.verify(token, {});
    expect(first.ok).toBe(true);
    expect(second).not.toBe(first);
    expect(second).toStrictEqual(first);
    expect(check).toHaveBeenCalledTimes(2);
  });

  it("answers a verified token again without checking the signature", async () => {
    at(0);
    const check = vi.spyOn(globalThis.crypto.subtle, "verify");
    const verify = verifier({ memo: true });
    const token = await sign({ roles: ["admin"] });
    const first = await verify.verify(token, {});
    const second = await verify.verify(token, {});
    expect(first).toMatchObject({ ok: true, claims: { sub: "u1" } });
    expect(second).toBe(first);
    expect(check).toHaveBeenCalledTimes(1);
  });

  it("shares one verification between concurrent calls", async () => {
    at(0);
    const check = vi.spyOn(globalThis.crypto.subtle, "verify");
    const verify = verifier({ memo: {} });
    const token = await sign();
    const [first, second] = await Promise.all([
      verify.verify(token, {}),
      verify.verify(token, {}),
    ]);
    expect(first.ok).toBe(true);
    expect(second).toBe(first);
    expect(check).toHaveBeenCalledTimes(1);
  });

  it("freezes the result it hands to every caller", async () => {
    at(0);
    const verify = verifier({ memo: true });
    const result = await verify.verify(await sign({ roles: ["admin"] }), {});
    expect(result.ok).toBe(true);
    expect(Object.isFrozen(result)).toBe(true);
    if (result.ok) {
      expect(Object.isFrozen(result.claims)).toBe(true);
      expect(Object.isFrozen(result.claims["roles"])).toBe(true);
      expect(Object.isFrozen(result.header)).toBe(true);
    }
  });

  it("keeps no failure", async () => {
    at(0);
    const check = vi.spyOn(globalThis.crypto.subtle, "verify");
    const verify = verifier({ memo: true });
    const forged = await sign({}, { key: { ...other, jwk: es.jwk } });
    expect(await verify.verify(forged, {})).toMatchObject({
      ok: false,
      cause: "invalid-signature",
    });
    expect(await verify.verify(forged, {})).toMatchObject({
      ok: false,
      cause: "invalid-signature",
    });
    expect(check).toHaveBeenCalledTimes(2);
    expect(await verify.verify("", {})).toMatchObject({ cause: "malformed" });
  });

  it("checks each call's own expectations", async () => {
    at(0);
    const verify = verifier({ memo: true });
    const token = await sign();
    const held = await verify.verify(token, {});
    expect(held.ok).toBe(true);
    expect(
      await verify.verify(token, { audience: "https://other.test" }),
    ).toMatchObject({ ok: false, cause: "wrong-audience" });
    expect(
      await verify.verify(token, { issuer: "https://evil.test" }),
    ).toMatchObject({ ok: false, cause: "wrong-issuer" });
    expect(await verify.verify(token, { typ: "dpop+jwt" })).toMatchObject({
      ok: false,
      cause: "wrong-token-type",
    });
    expect(await verify.verify(token, {})).toBe(held);
    const same = await verify.verify(token, { audience: AUDIENCE });
    expect(same).not.toBe(held);
    expect(await verify.verify(token, { audience: AUDIENCE })).toBe(same);
  });

  it("never answers past the token's exp", async () => {
    at(0);
    const verify = verifier({ memo: { maxAgeMs: 60_000 }, clockTolerance: 0 });
    const token = await sign({}, { exp: NOW + 30 });
    const held = await verify.verify(token, {});
    expect(held.ok).toBe(true);
    at(29);
    expect(await verify.verify(token, {})).toBe(held);
    at(31);
    expect(await verify.verify(token, {})).toMatchObject({
      ok: false,
      cause: "expired",
    });
  });

  it("verifies again after maxAgeMs, 60 seconds by default", async () => {
    at(0);
    const check = vi.spyOn(globalThis.crypto.subtle, "verify");
    const token = await sign();
    const byDefault = verifier({ memo: true });
    const held = await byDefault.verify(token, {});
    at(59);
    expect(await byDefault.verify(token, {})).toBe(held);
    at(61);
    const again = await byDefault.verify(token, {});
    expect(again).not.toBe(held);
    expect(again).toStrictEqual(held);
    expect(check).toHaveBeenCalledTimes(2);

    at(0);
    const short = verifier({ memo: { maxAgeMs: 5000 } });
    const first = await short.verify(token, {});
    at(4);
    expect(await short.verify(token, {})).toBe(first);
    at(6);
    expect(await short.verify(token, {})).not.toBe(first);
  });

  it("keeps a token held by clock tolerance alone out of the memo", async () => {
    at(0);
    const verify = verifier({ memo: true, clockTolerance: 30 });
    const token = await sign({}, { exp: NOW - 5 });
    const first = await verify.verify(token, {});
    expect(first.ok).toBe(true);
    expect(await verify.verify(token, {})).not.toBe(first);
  });

  it("keeps a token without exp out of the memo", async () => {
    at(0);
    const verify = verifier({ memo: true, typ: "secevent+jwt" });
    const token = await sign({}, { exp: null, typ: "secevent+jwt" });
    const first = await verify.verify(token, {});
    expect(first.ok).toBe(true);
    expect(await verify.verify(token, {})).not.toBe(first);
  });

  it("drops the least recently used token past maxEntries", async () => {
    at(0);
    const verify = verifier({ memo: { maxEntries: 2 } });
    const [a, b, c] = await Promise.all([
      sign({ n: 1 }),
      sign({ n: 2 }),
      sign({ n: 3 }),
    ]);
    const heldA = await verify.verify(a ?? "", {});
    const heldB = await verify.verify(b ?? "", {});
    expect(await verify.verify(a ?? "", {})).toBe(heldA);
    await verify.verify(c ?? "", {});
    expect(await verify.verify(a ?? "", {})).toBe(heldA);
    expect(await verify.verify(b ?? "", {})).not.toBe(heldB);
  });

  it("clamps maxEntries and maxAgeMs to a usable value", async () => {
    at(0);
    const token = await sign();
    const none = verifier({ memo: { maxAgeMs: 0 } });
    expect(await none.verify(token, {})).not.toBe(await none.verify(token, {}));
    const junk = verifier({
      memo: { maxEntries: Number.NaN, maxAgeMs: Number.NaN },
    });
    expect(await junk.verify(token, {})).toBe(await junk.verify(token, {}));
    const one = verifier({ memo: { maxEntries: 0 } });
    expect(await one.verify(token, {})).toBe(await one.verify(token, {}));
  });

  it("forgets every token on purgeKeys", async () => {
    at(0);
    const verify = verifier({ memo: true });
    const token = await sign();
    const held = await verify.verify(token, {});
    expect(await verify.verify(token, {})).toBe(held);
    verify.purgeKeys();
    const again = await verify.verify(token, {});
    expect(again).not.toBe(held);
    expect(again.ok).toBe(true);
  });

  it("forgets every token when a refetch replaces the key list", async () => {
    at(0);
    let keys = [es.jwk];
    const fake = fakeFetch(() =>
      json({ keys }, 200, { "cache-control": "public, max-age=3600" }),
    );
    const verify = verifier({
      jwks: "https://login.test/jwks",
      fetch: fake.fetch,
      memo: true,
    });
    const token = await sign();
    const held = await verify.verify(token, {});
    expect(await verify.verify(token, {})).toBe(held);
    keys = [other.jwk];
    expect((await verify.verify(await sign({}, { key: other }), {})).ok).toBe(
      true,
    );
    expect(await verify.verify(token, {})).toMatchObject({
      ok: false,
      cause: "unknown-kid",
    });
  });

  it("serves an HS256 secret verifier too", async () => {
    at(0);
    const secret = "0123456789abcdef0123456789abcdef";
    const verify = verifier({
      jwks: { secret },
      algorithms: ["HS256"],
      memo: true,
    });
    const token = await new SignJWT({ sub: "u1" })
      .setProtectedHeader({ alg: "HS256", typ: "JWT" })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setExpirationTime(NOW + 600)
      .sign(new TextEncoder().encode(secret));
    const held = await verify.verify(token, {});
    expect(held.ok).toBe(true);
    expect(await verify.verify(token, {})).toBe(held);
  });

  it("is owned by the verifier: two verifiers share nothing", async () => {
    at(0);
    const check = vi.spyOn(globalThis.crypto.subtle, "verify");
    const token = await sign();
    const first = await verifier({ memo: true }).verify(token, {});
    const second = await verifier({ memo: true }).verify(token, {});
    expect(second).not.toBe(first);
    expect(check).toHaveBeenCalledTimes(2);
  });

  it("serves jwtSubjectResolver, which keeps one verifier", async () => {
    at(0);
    const check = vi.spyOn(globalThis.crypto.subtle, "verify");
    const resolve = jwtSubjectResolver({
      jwks: { keys: [es.jwk] },
      issuer: ISSUER,
      audience: AUDIENCE,
      memo: true,
    });
    const token = await sign();
    const first = await resolve(token);
    const second = await resolve(token);
    expect(first.principal?.id).toBe("u1");
    expect(second.principal?.id).toBe("u1");
    expect(check).toHaveBeenCalledTimes(1);
  });
});
