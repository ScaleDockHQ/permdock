import { beforeAll, describe, expect, it } from "vitest";

import type { AuthEvent } from "../../src/core/event-types.ts";
import type { WimseSubjectOptions } from "../../src/jwt/index.ts";
import type { Pair } from "./workload-kit.ts";

import {
  memoryReplayStore,
  subjectFromWimse,
  workloadTrust,
} from "../../src/jwt/index.ts";
import { digest, keyPair, seconds, sign, signed } from "./workload-kit.ts";

const ID = "wimse://example.org/reports";
const ORIGIN = "https://api.example.org";
const AUD = `${ORIGIN}/invoices`;
const ENDPOINT = `https://internal:8443/invoices?page=2`;
const COVERED = ["@method", "@path", "@query", "workload-identity-token"];

type Claims = Readonly<Record<string, unknown>>;

describe(subjectFromWimse, () => {
  let issuer: Pair;
  let workload: Pair;
  let other: Pair;

  beforeAll(async () => {
    [issuer, workload, other] = await Promise.all([
      keyPair(),
      keyPair(),
      keyPair(),
    ]);
  });

  const wit = (claims: Claims = {}, header: Claims = {}, jwk: Claims = {}) =>
    sign(
      issuer,
      { kid: "k1", typ: "wit+jwt", ...header },
      {
        sub: ID,
        exp: seconds() + 600,
        cnf: { jwk: { ...workload.publicJwk, alg: "ES256", ...jwk } },
        ...claims,
      },
    );
  const wpt = (
    token: string,
    claims: Claims = {},
    header: Claims = {},
    pair: Pair = workload,
  ) =>
    sign(
      pair,
      { typ: "wpt+jwt", ...header },
      {
        aud: AUD,
        exp: seconds() + 60,
        jti: crypto.randomUUID(),
        wth: digest(token),
        ...claims,
      },
    );
  const request = (headers: Record<string, string>, init: RequestInit = {}) =>
    new Request(ENDPOINT, { ...init, headers });

  async function resolve(
    incoming: Request,
    options: Partial<WimseSubjectOptions> = {},
  ) {
    const events: AuthEvent[] = [];
    const subject = await subjectFromWimse(incoming, {
      trust: workloadTrust({
        trustDomains: {
          "example.org": { keys: [{ ...issuer.publicJwk, kid: "k1" }] },
        },
      }),
      origin: ORIGIN,
      onAuth: (event) => {
        events.push(event);
      },
      ...options,
    });
    return { id: subject.principal?.id, cause: events[0]?.cause };
  }

  async function withProof(
    claims: Claims = {},
    header: Claims = {},
    extra: Record<string, string> = {},
    pair?: Pair,
  ): Promise<Request> {
    const token = await wit();
    return request({
      "Workload-Identity-Token": token,
      Authorization: `WPT ${await wpt(token, claims, header, pair)}`,
      ...extra,
    });
  }

  async function withSignature(
    change: {
      readonly components?: readonly string[];
      readonly parameters?: string;
      readonly audience?: string;
      readonly created?: number;
      readonly expires?: number;
      readonly tag?: string;
      readonly headers?: Record<string, string>;
      readonly init?: RequestInit;
      readonly pair?: Pair;
    } = {},
  ): Promise<Request> {
    const now = seconds();
    return signed(
      change.pair ?? workload,
      request(
        { "Workload-Identity-Token": await wit(), ...change.headers },
        change.init,
      ),
      change.components ?? COVERED,
      `;created=${String(change.created ?? now)};expires=${String(change.expires ?? now + 60)};nonce="${crypto.randomUUID()}";tag="${change.tag ?? "wimse-workload-to-workload"}";wimse-aud="${change.audience ?? AUD}"${change.parameters ?? ""}`,
    );
  }

  describe("the Workload Identity Token", () => {
    it("is anonymous without one, and reports nothing", async () => {
      expect(await resolve(request({}))).toStrictEqual({
        id: undefined,
        cause: undefined,
      });
    });

    it("never accepts one without a proof", async () => {
      const token = await wit();
      for (const headers of [
        { "Workload-Identity-Token": token },
        { "Workload-Identity-Token": token, Authorization: `Bearer ${token}` },
        { "Workload-Identity-Token": token, Authorization: "WPT" },
      ]) {
        expect(await resolve(request(headers))).toStrictEqual({
          id: undefined,
          cause: "workload-proof-invalid",
        });
      }
    });

    it.each([
      ["another typ", {}, { typ: "JWT" }, {}, "wrong-token-type"],
      ["a past exp", { exp: 1 }, {}, {}, "expired"],
      ["no cnf", { cnf: undefined }, {}, {}, "invalid-claims"],
      ["a private key in cnf", {}, {}, { d: "x" }, "invalid-claims"],
      ["no cnf.jwk.alg", {}, {}, { alg: undefined }, "invalid-claims"],
      ["a symmetric cnf.jwk.alg", {}, {}, { alg: "HS256" }, "invalid-claims"],
      [
        "another trust domain",
        { sub: "wimse://evil.test/a" },
        {},
        {},
        "wrong-issuer",
      ],
      [
        "no workload path",
        { sub: "wimse://example.org" },
        {},
        {},
        "invalid-claims",
      ],
    ])("refuses %s", async (_name, claims, header, jwk, cause) => {
      const token = await wit(claims, header, jwk);
      const incoming = request({
        "Workload-Identity-Token": token,
        Authorization: `WPT ${await wpt(token)}`,
      });
      expect(await resolve(incoming)).toStrictEqual({ id: undefined, cause });
    });

    it("needs an audience from configuration", async () => {
      expect(
        await resolve(await withProof(), { origin: [], audience: [] }),
      ).toStrictEqual({ id: undefined, cause: "wrong-audience" });
    });
  });

  describe("a Workload Proof Token", () => {
    it.each<[string, Claims, Claims]>([
      ["another audience", { aud: "https://other.test/invoices" }, {}],
      [
        "the audience of the Host it arrived on",
        { aud: "https://internal:8443/invoices" },
        {},
      ],
      ["another path", { aud: `${ORIGIN}/payments` }, {}],
      ["no exp", { exp: undefined }, {}],
      ["a past exp", { exp: 1 }, {}],
      ["a far exp", { exp: 9_999_999_999 }, {}],
      ["no jti", { jti: undefined }, {}],
      ["the hash of another token", { wth: digest("x") }, {}],
      ["a tth without a Txn-Token", { tth: digest("x") }, {}],
      [
        "an oth entry the request does not have",
        { oth: { "x-user": digest("x") } },
        {},
      ],
      ["an oth entry it cannot read", { oth: { "not a header": "x" } }, {}],
      ["another typ", {}, { typ: "JWT" }],
      ["an unknown crit", {}, { crit: ["b64"], b64: true }],
    ])("refuses %s", async (_name, claims, header) => {
      expect(await resolve(await withProof(claims, header))).toStrictEqual({
        id: undefined,
        cause: "workload-proof-invalid",
      });
    });

    it("refuses a proof made with another key", async () => {
      expect(
        (await resolve(await withProof({}, {}, {}, other))).id,
      ).toBeUndefined();
    });

    it("refuses a context token the proof does not cover", async () => {
      expect(
        (await resolve(await withProof({}, {}, { "Txn-Token": "t" }))).id,
      ).toBeUndefined();
      expect(
        (
          await resolve(await withProof({}, {}, { "X-User-Token": "u" }), {
            contextHeaders: ["X-User-Token"],
          })
        ).id,
      ).toBeUndefined();
    });

    it("refuses a proof used twice", async () => {
      const replay = memoryReplayStore();
      const incoming = await withProof();
      expect((await resolve(incoming, { replay })).id).toBe(ID);
      expect((await resolve(incoming, { replay })).cause).toBe(
        "workload-proof-invalid",
      );
    });

    it("accepts a proof for this service and its context tokens", async () => {
      const incoming = await withProof(
        { tth: digest("t"), oth: { "x-user-token": digest("u") } },
        {},
        { "Txn-Token": "t", "X-User-Token": " u " },
      );
      expect(
        await resolve(incoming, { contextHeaders: ["X-User-Token"] }),
      ).toStrictEqual({ id: ID, cause: undefined });
      expect(
        (
          await resolve(await withProof({ aud: "reports-api" }), {
            audience: "reports-api",
          })
        ).id,
      ).toBe(ID);
    });
  });

  describe("an HTTP message signature", () => {
    it.each<[string, Parameters<typeof withSignature>[0]]>([
      ["another audience", { audience: "https://other.test/invoices" }],
      [
        "a path it does not cover",
        { components: COVERED.filter((name) => name !== "@path") },
      ],
      [
        "a query it does not cover",
        { components: COVERED.filter((name) => name !== "@query") },
      ],
      ["a token it does not cover", { components: COVERED.slice(0, 3) }],
      ["a keyid", { parameters: ';keyid="k"' }],
      ["an alg", { parameters: ';alg="ecdsa-p256-sha256"' }],
      ["another tag", { tag: "web-bot-auth" }],
      ["a past expires", { expires: 1 }],
      ["a far expires", { expires: 9_999_999_999 }],
      [
        "a created in the future",
        { created: seconds() + 100, expires: seconds() + 120 },
      ],
      [
        "an uncovered Authorization",
        { headers: { Authorization: "Bearer x" } },
      ],
      ["an uncovered Txn-Token", { headers: { "Txn-Token": "t" } }],
      ["a body without a digest", { init: { method: "POST", body: "{}" } }],
      [
        "a signed response it cannot give",
        { parameters: ";wimse-sign-response" },
      ],
    ])("refuses %s", async (_name, change) => {
      expect(await resolve(await withSignature(change))).toStrictEqual({
        id: undefined,
        cause: "workload-proof-invalid",
      });
    });

    it("refuses a signature made with another key, or two of them", async () => {
      expect(
        (await resolve(await withSignature({ pair: other }))).id,
      ).toBeUndefined();
      const incoming = await withSignature();
      incoming.headers.set(
        "Signature-Input",
        `${incoming.headers.get("Signature-Input") ?? ""}, b=("@method");created=1;tag="wimse-workload-to-workload"`,
      );
      expect((await resolve(incoming)).id).toBeUndefined();
    });

    it("refuses a body that does not match its digest", async () => {
      const body = {
        components: [...COVERED, "content-digest", "content-type"],
        headers: {
          "Content-Type": "application/json",
          "Content-Digest": `sha-256=:${btoa(String.fromCodePoint(...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("{}")))))}:`,
        },
      };
      expect(
        (
          await resolve(
            await withSignature({
              ...body,
              init: { method: "POST", body: "{}" },
            }),
          )
        ).id,
      ).toBe(ID);
      expect(
        (
          await resolve(
            await withSignature({
              ...body,
              init: { method: "POST", body: '{"a":1}' },
            }),
          )
        ).id,
      ).toBeUndefined();
    });

    it("refuses a nonce used twice", async () => {
      const replay = memoryReplayStore();
      const incoming = await withSignature();
      expect((await resolve(incoming, { replay })).id).toBe(ID);
      expect((await resolve(incoming, { replay })).id).toBeUndefined();
    });

    it("accepts a request for a signed response once the app signs", async () => {
      const incoming = await withSignature({
        parameters: ";wimse-sign-response",
      });
      expect((await resolve(incoming, { signsResponses: true })).id).toBe(ID);
    });

    it("needs both proofs to hold when the request has both", async () => {
      const token = await wit();
      const both = async (claims: Claims) =>
        signed(
          workload,
          request({
            "Workload-Identity-Token": token,
            Authorization: `WPT ${await wpt(token, claims)}`,
          }),
          [...COVERED, "authorization"],
          `;created=${String(seconds())};expires=${String(seconds() + 60)};nonce="n";tag="wimse-workload-to-workload";wimse-aud="${AUD}"`,
        );
      expect((await resolve(await both({}))).id).toBe(ID);
      expect((await resolve(await both({ aud: "x" }))).id).toBeUndefined();
    });
  });
});
