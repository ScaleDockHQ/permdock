import { beforeAll, describe, expect, it } from "vitest";

import type { AuthEvent } from "../../src/core/event-types.ts";
import type { JwtSvidSubjectOptions } from "../../src/jwt/index.ts";
import type { Pair } from "./workload-kit.ts";

import { subjectFromJwtSvid, workloadTrust } from "../../src/jwt/index.ts";
import { keyPair, seconds, sign } from "./workload-kit.ts";

const ID = "spiffe://example.org/ns/prod/sa/reports";
const AUDIENCE = "spiffe://example.org/ns/prod/sa/api";

describe(subjectFromJwtSvid, () => {
  let issuer: Pair;
  let foreign: Pair;

  beforeAll(async () => {
    [issuer, foreign] = await Promise.all([keyPair(), keyPair()]);
  });

  const bundle = (pair: Pair, use = "jwt-svid") => ({
    keys: [{ ...pair.publicJwk, kid: "k1", use }],
  });
  const token = (
    claims: Readonly<Record<string, unknown>> = {},
    header: Readonly<Record<string, unknown>> = {},
    pair: Pair = issuer,
  ) =>
    sign(
      pair,
      { kid: "k1", ...header },
      { sub: ID, aud: AUDIENCE, exp: seconds() + 60, ...claims },
    );

  async function resolve(
    jwt: string | undefined,
    options: Partial<JwtSvidSubjectOptions> = {},
  ) {
    const events: AuthEvent[] = [];
    const subject = await subjectFromJwtSvid(jwt, {
      trust: workloadTrust({
        trustDomains: {
          "example.org": bundle(issuer),
          "partner.test": bundle(foreign),
        },
      }),
      audience: AUDIENCE,
      onAuth: (event) => {
        events.push(event);
      },
      ...options,
    });
    return { subject, cause: events[0]?.cause, source: events[0]?.source };
  }

  it.each([
    ["no token", undefined, undefined],
    ["a token that is no JWT", "nope", "invalid-claims"],
  ])("is anonymous for %s", async (_name, jwt, cause) => {
    const result = await resolve(jwt);
    expect(result.subject.principal).toBeNull();
    expect(result.cause).toBe(cause);
  });

  it.each([
    ["no aud", { aud: undefined }, {}, "wrong-audience"],
    [
      "another audience",
      { aud: "spiffe://example.org/db" },
      {},
      "wrong-audience",
    ],
    ["no exp", { exp: undefined }, {}, "malformed"],
    ["a past exp", { exp: 1 }, {}, "expired"],
    ["a WIT", {}, { typ: "wit+jwt" }, "wrong-token-type"],
    ["an access token", {}, { typ: "at+jwt" }, "wrong-token-type"],
    [
      "an unknown trust domain",
      { sub: "spiffe://evil.test/a" },
      {},
      "wrong-issuer",
    ],
    ["no sub", { sub: undefined }, {}, "invalid-claims"],
  ])("refuses %s", async (_name, claims, header, cause) => {
    const result = await resolve(await token(claims, header));
    expect(result.subject.principal).toBeNull();
    expect(result).toMatchObject({ cause, source: "jwt-svid" });
  });

  it.each([
    "spiffe://example.org",
    "spiffe://example.org/",
    "spiffe://example.org/a/",
    "spiffe://example.org/a//b",
    "spiffe://example.org/a/../b",
    "spiffe://example.org/a%20b",
    "spiffe://example.org/a?b=c",
    "spiffe://example.org/a#b",
    "spiffe://example.org:8443/a",
    "spiffe://user@example.org/a",
    "spiffe://Example.org/a",
    "wimse://example.org/a",
    `spiffe://example.org/${"a".repeat(2048)}`,
    "reports",
  ])("refuses the malformed SPIFFE ID %s", async (sub) => {
    const result = await resolve(await token({ sub }));
    expect(result.subject.principal).toBeNull();
    expect(result.cause).toBe("invalid-claims");
  });

  it("refuses a domain that signs for another one", async () => {
    const result = await resolve(await token({}, {}, foreign));
    expect(result.subject.principal).toBeNull();
    expect(result.cause).toBe("invalid-signature");
  });

  it("uses only the jwt-svid keys of a bundle", async () => {
    for (const use of ["x509-svid", "wit-svid", "sig"]) {
      const result = await resolve(await token(), {
        trust: workloadTrust({
          trustDomains: { "example.org": bundle(issuer, use) },
        }),
      });
      expect(result.subject.principal).toBeNull();
    }
  });

  it("refuses an empty audience option", async () => {
    const result = await resolve(await token(), { audience: [] });
    expect(result.subject.principal).toBeNull();
    expect(result.cause).toBe("wrong-audience");
  });

  it.each([{}, { typ: "JWT" }, { typ: "JOSE" }])(
    "resolves a workload for the header %j",
    async (header) => {
      const { subject, cause } = await resolve(await token({}, header));
      expect(cause).toBeUndefined();
      expect(subject).toStrictEqual({
        principal: {
          id: ID,
          kind: "workload",
          issuer: "spiffe://example.org",
          trustDomain: "example.org",
        },
        context: {},
      });
    },
  );

  it("fetches a bundle URL once and rereads it for a new key", async () => {
    let served = bundle(foreign);
    let fetches = 0;
    const trust = workloadTrust({
      trustDomains: { "example.org": "https://spire.example.org/bundle" },
      fetch: () => {
        fetches += 1;
        return Promise.resolve(Response.json(served));
      },
    });
    const old = await token({}, {}, foreign);
    expect((await resolve(old, { trust })).subject.principal).not.toBeNull();
    expect((await resolve(old, { trust })).subject.principal).not.toBeNull();
    expect(fetches).toBe(1);
    served = { keys: [{ ...issuer.publicJwk, kid: "k2", use: "jwt-svid" }] };
    const next = await token({}, { kid: "k2" });
    expect((await resolve(next, { trust })).subject.principal).not.toBeNull();
    expect(fetches).toBe(2);
  });

  it("is anonymous when the bundle cannot be read", async () => {
    const trust = workloadTrust({
      trustDomains: { "example.org": "https://spire.example.org/bundle" },
      fetch: () => Promise.resolve(new Response("", { status: 503 })),
    });
    const result = await resolve(await token(), { trust });
    expect(result.subject.principal).toBeNull();
    expect(result.cause).toBe("jwks-unavailable");
  });
});

describe(workloadTrust, () => {
  it.each([
    {},
    { "spiffe://example.org": { keys: [] } },
    { Example: { keys: [] } },
  ])("rejects the trust domains %j", (trustDomains) => {
    expect(() => workloadTrust({ trustDomains })).toThrow(/^PermDock: /u);
  });
});
