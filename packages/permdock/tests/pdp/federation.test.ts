import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import type {
  FederationEntity,
  FederationTrustOptions,
} from "../../src/pdp/index.ts";
import type { Pair } from "../jwt/workload-kit.ts";
import type { Entity } from "./federation-kit.ts";

import { federationTrust, remotePdp } from "../../src/pdp/index.ts";
import { keyPair, seconds } from "../jwt/workload-kit.ts";
import {
  ANCHOR,
  ENTITY_TYPE,
  OPERATOR,
  PDP,
  PDP_METADATA,
  federation,
  jwksOf,
  serve,
} from "./federation-kit.ts";

type Network = {
  readonly anchor: Entity;
  readonly operator: Entity;
  readonly pdp: Entity;
};
type Json = Readonly<Record<string, unknown>>;

describe(federationTrust, () => {
  let base: Network;
  let stranger: Pair;

  beforeAll(async () => {
    [base, stranger] = await Promise.all([federation(), keyPair()]);
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  const trustOver = (
    entities: readonly Entity[],
    trustAnchors?: FederationTrustOptions["trustAnchors"],
  ) => {
    const net = serve(entities);
    return {
      net,
      trust: federationTrust({
        trustAnchors: trustAnchors ?? { [ANCHOR]: jwksOf(base.anchor.pair) },
        entityType: ENTITY_TYPE,
        fetch: net.fetch,
      }),
    };
  };
  const resolve = (
    change: Partial<Network> = {},
    id = PDP,
  ): Promise<FederationEntity | null> =>
    trustOver(Object.values({ ...base, ...change })).trust.resolve(id);

  const claims = (entity: Entity, extra: Json): Entity => ({
    ...entity,
    claims: { ...entity.claims, ...extra },
  });
  const about = (entity: Entity, id: string, extra: Json): Entity => ({
    ...entity,
    about: { ...entity.about, [id]: extra },
  });

  describe("an untrusted entity", () => {
    it.each([
      "http://pdp.example/tenant",
      "https://pdp.example/tenant?x=1",
      "https://pdp.example/tenant#x",
      "https://user@pdp.example/tenant",
      "pdp.example",
      "https://pdp.example/tenant/",
    ])("is the one named %s", async (id) => {
      expect(await resolve({}, id)).toBeNull();
    });

    it("is one whose chain ends at another anchor", async () => {
      const other = trustOver(Object.values(base), {
        "https://other.example": jwksOf(base.anchor.pair),
      });
      expect(await other.trust.resolve(PDP)).toBeNull();
    });

    it("is one whose anchor does not hold the configured key", async () => {
      const other = trustOver(Object.values(base), {
        [ANCHOR]: jwksOf(stranger),
      });
      expect(await other.trust.resolve(PDP)).toBeNull();
    });

    it.each<[string, (net: Network) => Partial<Network>]>([
      [
        "no hints",
        ({ pdp }) => ({ pdp: claims(pdp, { authority_hints: undefined }) }),
      ],
      [
        "a hint that leads back to it",
        ({ pdp, operator }) => ({
          pdp,
          operator: claims(operator, { authority_hints: [PDP, OPERATOR] }),
        }),
      ],
      [
        "another typ",
        ({ pdp }) => ({ pdp: { ...pdp, header: { typ: "JWT" } } }),
      ],
      [
        "no kid",
        ({ pdp }) => ({ pdp: { ...pdp, header: { kid: undefined } } }),
      ],
      [
        "an unknown kid",
        ({ operator }) => ({
          operator: { ...operator, header: { kid: "k2" } },
        }),
      ],
      [
        "an expired configuration",
        ({ pdp }) => ({ pdp: claims(pdp, { exp: 1 }) }),
      ],
      [
        "a configuration from the future",
        ({ pdp }) => ({ pdp: claims(pdp, { iat: 9_999_999_999 }) }),
      ],
      ["no iat", ({ pdp }) => ({ pdp: claims(pdp, { iat: undefined }) })],
      [
        "a claim it must understand",
        ({ pdp }) => ({ pdp: claims(pdp, { crit: ["x"] }) }),
      ],
      [
        "a claim of the other kind",
        ({ pdp }) => ({ pdp: claims(pdp, { constraints: {} }) }),
      ],
      [
        "a null metadata value",
        ({ pdp }) => ({
          pdp: claims(pdp, {
            metadata: { [ENTITY_TYPE]: { ...PDP_METADATA, x: null } },
          }),
        }),
      ],
      [
        "no metadata of the entity type",
        ({ pdp }) => ({ pdp: claims(pdp, { metadata: {} }) }),
      ],
      [
        "an expired statement above it",
        ({ anchor }) => ({ anchor: about(anchor, OPERATOR, { exp: 1 }) }),
      ],
      [
        "hints in a statement about it",
        ({ operator }) => ({
          operator: about(operator, PDP, { authority_hints: [ANCHOR] }),
        }),
      ],
      [
        "an http fetch endpoint above it",
        ({ operator }) => ({
          operator: claims(operator, {
            metadata: {
              federation_entity: {
                federation_fetch_endpoint: "http://operator.example/fetch",
              },
            },
          }),
        }),
      ],
    ])("is one with %s", async (_name, change) => {
      expect(await resolve(change(base))).toBeNull();
    });

    it("is one whose superior lists other keys for it", async () => {
      expect(
        await resolve({
          operator: about(base.operator, PDP, { jwks: jwksOf(stranger) }),
        }),
      ).toBeNull();
      expect(
        await resolve({
          anchor: about(base.anchor, OPERATOR, { jwks: jwksOf(stranger) }),
        }),
      ).toBeNull();
    });

    it("is one whose keys share a kid", async () => {
      const { keys } = jwksOf(base.pdp.pair);
      expect(
        await resolve({
          pdp: claims(base.pdp, { jwks: { keys: [...keys, ...keys] } }),
        }),
      ).toBeNull();
    });
  });

  describe("constraints", () => {
    it.each<[string, Json]>([
      ["max_path_length", { max_path_length: 0 }],
      ["a malformed max_path_length", { max_path_length: "1" }],
      [
        "permitted names",
        {
          naming_constraints: {
            permitted: [".example"],
            excluded: ["pdp.example"],
          },
        },
      ],
      [
        "a host that is not a subdomain",
        {
          naming_constraints: {
            permitted: ["operator.example", ".pdp.example"],
          },
        },
      ],
      [
        "a malformed name list",
        { naming_constraints: { excluded: "pdp.example" } },
      ],
      ["a malformed name", { naming_constraints: { permitted: [1] } }],
      ["allowed_entity_types", { allowed_entity_types: ["openid_provider"] }],
      ["no entity types", { allowed_entity_types: [] }],
    ])("stop a chain by %s", async (_name, constraints) => {
      expect(
        await resolve({
          anchor: about(base.anchor, OPERATOR, { constraints }),
        }),
      ).toBeNull();
    });

    it.each([
      "pdp.example",
      "pdp.example.",
      "PDP.Example",
      ".example",
      ".example.",
    ])("stop an entity under the excluded name %s", async (name) => {
      const constraints = { naming_constraints: { excluded: [name] } };
      expect(
        await resolve({
          anchor: about(base.anchor, OPERATOR, { constraints }),
        }),
      ).toBeNull();
    });

    it.each([
      "*.example",
      "https://other.test",
      "other.test/path",
      "other.test:443",
      "user@other.test",
      "other..test",
      "other%2Etest",
      "other_1.test",
      "-other.test",
      "192.0.2.1",
      "[2001:db8::1]",
      " other.test",
      ".",
      "",
      null,
      1,
    ])("make a chain with the unreadable name %j invalid", async (name) => {
      for (const naming_constraints of [
        { excluded: [name] },
        // A readable name that already matches does not hide the bad one.
        { permitted: [".example", name] },
      ]) {
        expect(
          await resolve({
            anchor: about(base.anchor, OPERATOR, {
              constraints: { naming_constraints },
            }),
          }),
        ).toBeNull();
      }
    });

    it("compare a Unicode name with a Punycode host, both ways", async () => {
      const id = "https://xn--bcher-kva.example";
      const pdp = { ...base.pdp, id };
      const under = (naming_constraints: Json): Promise<unknown> =>
        resolve(
          {
            pdp,
            anchor: about(base.anchor, OPERATOR, {
              constraints: { naming_constraints },
            }),
          },
          id,
        );
      expect(await under({ excluded: ["b\u00FCcher.example"] })).toBeNull();
      expect(await under({ excluded: ["B\u00DCCHER.example."] })).toBeNull();
      expect(await under({ excluded: ["m\u00FCller.example"] })).not.toBeNull();
      expect(
        await under({ permitted: ["b\u00FCcher.example", "operator.example"] }),
      ).not.toBeNull();
    });

    it("stop an address when names are constrained", async () => {
      const id = "https://192.0.2.1";
      const pdp = { ...base.pdp, id };
      expect(await resolve({ pdp }, id)).not.toBeNull();
      expect(
        await resolve(
          {
            pdp,
            anchor: about(base.anchor, OPERATOR, {
              constraints: { naming_constraints: { excluded: [".test"] } },
            }),
          },
          id,
        ),
      ).toBeNull();
    });

    it("let a chain within them through", async () => {
      const constraints = {
        max_path_length: 1,
        naming_constraints: { permitted: [".EXAMPLE"] },
        allowed_entity_types: [ENTITY_TYPE],
        unknown: true,
      };
      expect(
        await resolve({
          anchor: about(base.anchor, OPERATOR, { constraints }),
          operator: about(base.operator, PDP, {
            constraints: { max_path_length: 0 },
          }),
        }),
      ).not.toBeNull();
    });
  });

  describe("metadata", () => {
    it("is refused when it breaks the policy of a superior", async () => {
      const policy = (operators: Json): Json => ({
        metadata_policy: { [ENTITY_TYPE]: { capabilities: operators } },
      });
      expect(
        await resolve({
          anchor: about(base.anchor, OPERATOR, policy({ essential: true })),
        }),
      ).toBeNull();
      expect(
        await resolve({
          anchor: about(base.anchor, OPERATOR, policy({ value: ["a"] })),
          operator: about(base.operator, PDP, policy({ value: ["b"] })),
        }),
      ).toBeNull();
    });

    it("takes the immediate superior's values, then the policy", async () => {
      const entity = await resolve({
        anchor: about(base.anchor, OPERATOR, {
          metadata_policy: {
            [ENTITY_TYPE]: { capabilities: { subset_of: ["a", "b"] } },
          },
          metadata: { [ENTITY_TYPE]: { ignored: true } },
        }),
        operator: about(base.operator, PDP, {
          metadata: { [ENTITY_TYPE]: { capabilities: ["b", "c"] } },
        }),
      });
      expect(entity?.metadata).toStrictEqual({
        ...PDP_METADATA,
        capabilities: ["b"],
      });
    });
  });

  it("resolves a chain, with its anchor and its first exp", async () => {
    const exp = seconds() + 120;
    expect(
      await resolve({ anchor: about(base.anchor, OPERATOR, { exp }) }),
    ).toStrictEqual({
      metadata: PDP_METADATA,
      trustAnchor: ANCHOR,
      expiresAt: exp,
    });
  });

  it("resolves a PDP that the anchor runs itself", async () => {
    const anchor = claims(base.anchor, {
      metadata: { [ENTITY_TYPE]: PDP_METADATA },
    });
    expect((await resolve({ anchor }, ANCHOR))?.trustAnchor).toBe(ANCHOR);
  });

  it("tries a configured anchor first and the next hint after a failure", async () => {
    const pdp = claims(base.pdp, {
      authority_hints: ["https://gone.example", OPERATOR],
    });
    expect((await resolve({ pdp }))?.trustAnchor).toBe(ANCHOR);
    const direct = claims(base.pdp, { authority_hints: [OPERATOR, ANCHOR] });
    const { net, trust } = trustOver([base.anchor, base.operator, direct]);
    expect(await trust.resolve(PDP)).not.toBeNull();
    expect(net.urls.some((url) => url.startsWith(OPERATOR))).toBe(false);
  });

  it("stops after a bounded number of requests", async () => {
    const ids = Array.from(
      { length: 40 },
      (_, index) => `https://i${String(index)}.example`,
    );
    const maze = ids.map((id): Entity => ({
      id,
      pair: stranger,
      claims: { authority_hints: ids.filter((other) => other !== id) },
    }));
    const pdp = claims(base.pdp, { authority_hints: ids });
    const { net, trust } = trustOver([pdp, ...maze]);
    expect(await trust.resolve(PDP)).toBeNull();
    expect(net.urls.length).toBeLessThanOrEqual(32);
  });

  it("is null when a fetch throws, redirects or answers too much", async () => {
    const answers: readonly (() => Promise<Response>)[] = [
      () => Promise.reject(new TypeError("offline")),
      () =>
        Promise.resolve(
          new Response(null, { status: 302, headers: { location: ANCHOR } }),
        ),
      () => Promise.resolve(new Response("a".repeat(300_000))),
      () => Promise.resolve(new Response("not a statement")),
    ];
    for (const answer of answers) {
      const trust = federationTrust({
        trustAnchors: { [ANCHOR]: jwksOf(base.anchor.pair) },
        entityType: ENTITY_TYPE,
        fetch: answer,
      });
      expect(await trust.resolve(PDP)).toBeNull();
    }
  });

  it("keeps a chain until it expires and a failure for ten seconds", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { net, trust } = trustOver(Object.values(base));
    await Promise.all([trust.resolve(PDP), trust.resolve(PDP)]);
    await trust.resolve(PDP);
    expect(net.urls).toHaveLength(5);
    vi.setSystemTime(Date.now() + 601_000);
    expect(await trust.resolve(PDP)).not.toBeNull();
    expect(net.urls).toHaveLength(10);

    const { net: gone, trust: failing } = trustOver([]);
    await failing.resolve(PDP);
    await failing.resolve(PDP);
    expect(gone.urls).toHaveLength(1);
    vi.setSystemTime(Date.now() + 11_000);
    await failing.resolve(PDP);
    expect(gone.urls).toHaveLength(2);
  });

  it.each([
    [{}, ENTITY_TYPE],
    [{ "http://anchor.example": { keys: [{ kid: "a" }] } }, ENTITY_TYPE],
    [{ [ANCHOR]: { keys: [] } }, ENTITY_TYPE],
    [{ [ANCHOR]: { keys: [{ kty: "EC" }] } }, ENTITY_TYPE],
    [{ [ANCHOR]: { keys: [{ kid: "a" }] } }, ""],
    [{ [ANCHOR]: { keys: [{ kid: "a" }] } }, "federation_entity"],
  ])("rejects the configuration %j, %s", (trustAnchors, entityType) => {
    expect(() => federationTrust({ trustAnchors, entityType })).toThrow(
      /^PermDock: /u,
    );
  });

  it("does not combine with endpoints.evaluation", () => {
    const { trust } = trustOver([]);
    expect(() =>
      remotePdp({ url: PDP, trust, endpoints: { evaluation: PDP } }),
    ).toThrow(/trust/u);
  });
});
