import { beforeAll, describe, expect, it, vi } from "vitest";
import { z } from "zod";

import type {
  CredentialRequirement,
  CredentialTrustOptions,
  PresentationOptions,
  PresentationResult,
} from "../../src/jwt/index.ts";
import type { Credential } from "./credential-kit.ts";
import type { Pair } from "./workload-kit.ts";

import { credentialTrust, verifyPresentation } from "../../src/jwt/index.ts";
import {
  AUDIENCE,
  ISSUER,
  NONCE,
  STATUS_URI,
  VCT,
  disclose,
  issue,
  jwks,
  present,
  statusToken,
} from "./credential-kit.ts";
import { digest, keyPair, seconds } from "./workload-kit.ts";

type Json = Readonly<Record<string, unknown>>;

describe("presentations", () => {
  let issuer: Pair;
  let holder: Pair;
  let stranger: Pair;

  beforeAll(async () => {
    [issuer, holder, stranger] = await Promise.all([
      keyPair(),
      keyPair(),
      keyPair(),
    ]);
  });

  const verify = (
    vpToken: unknown,
    change: Partial<CredentialRequirement> = {},
    options: Partial<PresentationOptions> = {},
  ): Promise<PresentationResult> =>
    verifyPresentation(vpToken, {
      nonce: NONCE,
      audience: AUDIENCE,
      credentials: {
        licence: {
          trust: credentialTrust({ issuers: { [ISSUER]: jwks(issuer) } }),
          vct: VCT,
          trustFramework: "example",
          ...change,
        },
      },
      ...options,
    });
  const wallet = async (
    credential: Parameters<typeof issue>[2] = {},
    binding: Parameters<typeof present>[2] = {},
  ): Promise<Json> => ({
    licence: [
      await present(holder, await issue(issuer, holder, credential), binding),
    ],
  });

  describe(verifyPresentation, () => {
    it.each<[string, unknown]>([
      ["nothing", undefined],
      ["a string", "eyJ"],
      ["no credentials", {}],
      ["an empty list", { licence: [] }],
      ["no list", { licence: "a~b" }],
    ])("refuses a response with %s", async (_name, vpToken) => {
      expect(await verify(vpToken)).toMatchObject({
        ok: false,
        cause: "credentials-mismatch",
      });
    });

    it("refuses a credential nobody asked for, or two for one query", async () => {
      const { licence } = await wallet();
      expect(await verify({ licence, other: licence })).toMatchObject({
        cause: "credentials-mismatch",
      });
      expect(
        await verify({ licence: [licence, licence].flat() }),
      ).toMatchObject({ cause: "credentials-mismatch", credential: "licence" });
    });

    it.each<[string, Parameters<typeof issue>[2], string]>([
      [
        "of another type",
        { claims: { vct: "https://registry.example/other" } },
        "credentials-mismatch",
      ],
      [
        "of another issuer",
        { claims: { iss: "https://evil.example" } },
        "wrong-issuer",
      ],
      ["that names no issuer", { claims: { iss: undefined } }, "wrong-issuer"],
      ["that expired", { claims: { exp: 1 } }, "expired"],
      [
        "that is not valid yet",
        { claims: { nbf: 9_999_999_999 } },
        "not-yet-valid",
      ],
      ["with another typ", { header: { typ: "JWT" } }, "wrong-token-type"],
      [
        "without a holder key",
        { claims: { cnf: undefined } },
        "holder-binding-invalid",
      ],
      ["with another hash", { claims: { _sd_alg: "sha-512" } }, "malformed"],
      [
        "with an unknown status mechanism",
        { claims: { status: { other: {} } } },
        "status-unavailable",
      ],
      [
        "that discloses its exp",
        { hidden: { exp: 9_999_999_999 }, claims: { exp: undefined } },
        "malformed",
      ],
      [
        "that discloses its vct",
        { hidden: { vct: VCT }, claims: { vct: undefined } },
        "malformed",
      ],
      [
        "that discloses a name it has",
        { hidden: { country: "NL" }, claims: { country: "DE" } },
        "malformed",
      ],
      ["that discloses _sd", { hidden: { _sd: [] } }, "malformed"],
      [
        "that discloses __proto__",
        // SAFETY: the literal is a JSON object.
        { hidden: JSON.parse('{"__proto__":{}}') as Json },
        "malformed",
      ],
    ])("refuses a credential %s", async (_name, credential, cause) => {
      expect(await verify(await wallet(credential))).toStrictEqual({
        ok: false,
        cause,
        credential: "licence",
      });
    });

    it("refuses a credential signed with another key", async () => {
      const credential = await issue(stranger, holder);
      expect(
        await verify({ licence: [await present(holder, credential)] }),
      ).toMatchObject({ cause: "invalid-signature" });
    });

    it.each<[string, Parameters<typeof present>[2]]>([
      ["another nonce", { claims: { nonce: "other" } }],
      ["another audience", { claims: { aud: "x509_hash:other" } }],
      ["an audience list", { claims: { aud: [AUDIENCE] } }],
      ["another sd_hash", { claims: { sd_hash: digest("x") } }],
      ["no iat", { claims: { iat: undefined } }],
      ["an old iat", { claims: { iat: 1 } }],
      ["a future iat", { claims: { iat: 9_999_999_999 } }],
      ["another typ", { header: { typ: "JWT" } }],
      [
        "transaction data nobody checks",
        { claims: { transaction_data_hashes: ["x"] } },
      ],
    ])("refuses a Key Binding JWT with %s", async (_name, binding) => {
      expect(await verify(await wallet({}, binding))).toMatchObject({
        ok: false,
        cause: "holder-binding-invalid",
      });
    });

    it("refuses a presentation somebody else made, or without a binding", async () => {
      const credential = await issue(issuer, holder);
      expect(
        await verify({ licence: [await present(stranger, credential)] }),
      ).toMatchObject({ cause: "holder-binding-invalid" });
      const unbound = `${[credential.jwt, ...credential.disclosures].join("~")}~`;
      expect(await verify({ licence: [unbound] })).toMatchObject({
        cause: "holder-binding-invalid",
      });
      expect(await verify({ licence: [credential.jwt] })).toMatchObject({
        cause: "malformed",
      });
    });

    it("refuses a disclosure that was added or removed after signing", async () => {
      const credential = await issue(issuer, holder);
      const token = await present(holder, credential);
      const [first = ""] = credential.disclosures;
      expect(
        await verify({ licence: [token.replace(`~${first}`, "")] }),
      ).toMatchObject({ cause: "holder-binding-invalid" });
      expect(
        await verify({
          licence: [token.replace(first, `${first}~${disclose("role", "x")}`)],
        }),
      ).toMatchObject({ cause: "malformed" });
    });

    it.each<[string, (credential: Credential) => readonly string[]]>([
      ["that belongs to nothing", () => [disclose("role", "admin")]],
      ["sent twice", ({ disclosures: [first = ""] }) => [first, first]],
      ["that is no JSON", () => ["AAAA"]],
      ["that is not base64url", () => ["a+b"]],
    ])("refuses a disclosure %s", async (_name, change) => {
      const credential = await issue(issuer, holder);
      expect(
        await verify({
          licence: [
            await present(holder, {
              ...credential,
              disclosures: change(credential),
            }),
          ],
        }),
      ).toMatchObject({ cause: "malformed" });
    });

    it("refuses digests that repeat or sit in the wrong place", async () => {
      const member = disclose("role", "x");
      const element = disclose("x");
      for (const [claims, disclosures] of [
        [{ _sd: [digest("a"), digest("a")] }, []],
        [{ _sd: "a" }, []],
        [{ _sd: [1] }, []],
        [{ _sd: [digest(element)] }, [element]],
        [{ _sd: [], list: [{ "...": digest(member) }] }, [member]],
        [{ _sd: [], list: [{ "...": digest(element), x: 1 }] }, [element]],
        [{ _sd: [], "...": "x" }, []],
      ] as const) {
        const { jwt } = await issue(issuer, holder, { claims });
        expect(
          await verify({
            licence: [await present(holder, { jwt, disclosures })],
          }),
        ).toMatchObject({ cause: "malformed" });
      }
    });

    it("refuses claims nested past the limit", async () => {
      let deep: unknown = "x";
      for (let depth = 0; depth < 40; depth += 1) {
        deep = { deep };
      }
      expect(await verify(await wallet({ claims: { deep } }))).toMatchObject({
        cause: "malformed",
      });
    });

    it("refuses claims the schema does not accept, such as a withheld one", async () => {
      const credential = await issue(issuer, holder);
      expect(
        await verify(
          {
            licence: [
              await present(holder, { ...credential, disclosures: [] }),
            ],
          },
          { schema: z.object({ profession: z.string() }) },
        ),
      ).toMatchObject({ cause: "invalid-claims" });
    });

    it.each<Partial<PresentationOptions>>([
      { nonce: "" },
      { audience: "" },
      { credentials: {} },
    ])("rejects the options %j", async (options) => {
      await expect(verify({}, {}, options)).rejects.toThrow(/^PermDock: /u);
    });

    it("returns the disclosed claims as verified claims", async () => {
      const exp = seconds() + 60;
      const result = await verify(await wallet({ claims: { exp, sub: "7" } }));
      expect(result).toStrictEqual({
        ok: true,
        verified: [
          {
            verification: {
              trust_framework: "example",
              credential: { format: "dc+sd-jwt", vct: VCT, issuer: ISSUER },
            },
            claims: { profession: "physician", name: "Zoë", sub: "7" },
          },
        ],
        expiresAt: exp,
      });
      expect(result.ok && Object.isFrozen(result.verified[0]?.claims)).toBe(
        true,
      );
    });

    it("puts nested members and array elements in their place", async () => {
      const country = disclose("country", "NL");
      const address = disclose("address", { _sd: [digest(country)], zip: "1" });
      const spanish = disclose("es");
      const credential = await issue(issuer, holder, {
        hidden: {},
        claims: {
          _sd: [digest(address)],
          languages: ["nl", { "...": digest(spanish) }, { "...": digest("x") }],
        },
      });
      const result = await verify({
        licence: [
          await present(holder, {
            ...credential,
            disclosures: [country, address, spanish],
          }),
        ],
      });
      expect(result.ok && result.verified[0]?.claims).toStrictEqual({
        address: { zip: "1", country: "NL" },
        languages: ["nl", "es"],
      });
    });

    it("accepts a credential without exp, and a general type of it", async () => {
      const result = await verify(
        await wallet({
          claims: { exp: undefined, vct: "urn:x:surgeon", aka_vcts: [VCT] },
        }),
      );
      expect(result).toMatchObject({ ok: true });
      expect(result).not.toHaveProperty("expiresAt");
    });

    it("accepts a response without an optional credential", async () => {
      expect(await verify({}, { optional: true })).toStrictEqual({
        ok: true,
        verified: [],
      });
    });
  });

  describe("the status of a credential", () => {
    const listed = async (
      index: number,
      answer: () => Promise<Response>,
    ): Promise<{
      readonly check: () => Promise<PresentationResult>;
      readonly fetch: ReturnType<typeof vi.fn<typeof fetch>>;
    }> => {
      const load = vi.fn<typeof fetch>(answer);
      const trust = credentialTrust({
        issuers: { [ISSUER]: jwks(issuer) },
        fetch: load,
      });
      const vpToken = await wallet({
        claims: { status: { status_list: { idx: index, uri: STATUS_URI } } },
      });
      return { check: () => verify(vpToken, { trust }), fetch: load };
    };
    const serving =
      (token: string): (() => Promise<Response>) =>
      () =>
        Promise.resolve(new Response(token));

    it("refuses a credential whose list says revoked or suspended", async () => {
      for (const [bits, statuses] of [
        [1, [0, 1]],
        [2, [0, 2]],
        [4, [0, 3]],
        [8, [0, 255]],
      ] as const) {
        const token = await statusToken(issuer, statuses, bits);
        const { check } = await listed(1, serving(token));
        expect(await check()).toMatchObject({ cause: "credential-revoked" });
      }
    });

    it.each<[string, Parameters<typeof statusToken>[3]]>([
      ["another sub", { claims: { sub: "https://registry.example/status/2" } }],
      ["another typ", { header: { typ: "JWT" } }],
      ["a past exp", { claims: { exp: 1 } }],
      ["no list", { claims: { status_list: undefined } }],
      [
        "unknown bits",
        { claims: { status_list: { bits: 3, lst: "eNrbuRgAAhcBXQ" } } },
      ],
      [
        "a list that does not inflate",
        { claims: { status_list: { bits: 1, lst: "AAAA" } } },
      ],
    ])("refuses a Status List Token with %s", async (_name, change) => {
      const token = await statusToken(issuer, [0, 0], 1, change);
      const { check } = await listed(0, serving(token));
      expect(await check()).toMatchObject({ cause: "status-unavailable" });
    });

    it("refuses when the list is signed by another, out of range or gone", async () => {
      const foreign = await statusToken(stranger, [0], 1);
      const own = await statusToken(issuer, [0], 1);
      const answers: readonly [number, () => Promise<Response>][] = [
        [0, serving(foreign)],
        [8, serving(own)],
        [0, () => Promise.resolve(new Response("", { status: 404 }))],
        [0, () => Promise.reject(new TypeError("offline"))],
      ];
      for (const [index, answer] of answers) {
        const { check } = await listed(index, answer);
        expect(await check()).toMatchObject({ cause: "status-unavailable" });
      }
    });

    it("refuses a list that inflates past the limit", async () => {
      const token = await statusToken(
        issuer,
        Array.from({ length: 8_388_609 }, () => 0),
        8,
      );
      const { check } = await listed(0, serving(token));
      expect(await check()).toMatchObject({ cause: "status-unavailable" });
    });

    it("accepts a valid credential and reads the list once within its ttl", async () => {
      const token = await statusToken(issuer, [1, 0], 1);
      const { check, fetch: load } = await listed(1, serving(token));
      expect(await check()).toMatchObject({ ok: true });
      expect(await check()).toMatchObject({ ok: true });
      expect(load).toHaveBeenCalledTimes(1);
    });
  });

  describe("the status list cache", () => {
    it("keeps the last ten lists", async () => {
      const load = vi.fn<typeof fetch>(async (uri) => {
        const sub = new Request(uri).url;
        return new Response(
          await statusToken(issuer, [0], 1, { claims: { sub } }),
        );
      });
      const trust = credentialTrust({
        issuers: { [ISSUER]: jwks(issuer) },
        fetch: load,
      });
      const status = (id: number): Promise<string> =>
        trust.status(
          { status_list: { idx: 0, uri: `https://registry.example/s/${id}` } },
          ISSUER,
        );
      for (let id = 0; id <= 10; id += 1) {
        expect(await status(id)).toBe("valid");
      }
      await status(10);
      expect(load).toHaveBeenCalledTimes(11);
      await status(0);
      expect(load).toHaveBeenCalledTimes(12);
    });

    it("refuses a list that is not at an https address", async () => {
      const trust = credentialTrust({ issuers: { [ISSUER]: jwks(issuer) } });
      for (const uri of ["http://registry.example/s", "x", 1]) {
        expect(
          await trust.status({ status_list: { idx: 0, uri } }, ISSUER),
        ).toBe("unknown");
      }
    });
  });

  describe(credentialTrust, () => {
    it("rejects no issuers at all", () => {
      expect(() => credentialTrust({ issuers: {} })).toThrow(/^PermDock: /u);
      // SAFETY: a JavaScript caller can leave both mechanisms out.
      expect(() => credentialTrust({} as CredentialTrustOptions)).toThrow(
        /^PermDock: /u,
      );
    });
  });
});
