import type { JWK } from "jose";

import { calculateJwkThumbprint } from "jose";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { WebBotAuthKeys } from "../../src/server/web-bot-auth.ts";
import type { FakeFetch } from "../fakes/fetch.ts";

import { discoverViaSignatureAgent } from "../../src/server/signature-directory.ts";
import { fakeFetch, json } from "../fakes/fetch.ts";

const AGENT = "https://bots.example";
const DIRECTORY = `${AGENT}/.well-known/http-message-signatures-directory`;
const request = new Request("https://shop.example/api");

const okp = { kty: "OKP", crv: "Ed25519", x: "abc" } satisfies JWK;
const ec = { kty: "EC", crv: "P-256", x: "eHg", y: "eXk" } satisfies JWK;
const rsa = { kty: "RSA", n: "bm4", e: "AQAB" } satisfies JWK;

function discovery(transport: FakeFetch): WebBotAuthKeys {
  return discoverViaSignatureAgent({
    allow: ["bots.example"],
    fetch: transport.fetch,
  });
}

function serving(...keys: readonly unknown[]): FakeFetch {
  return fakeFetch(() => json({ keys }));
}

describe(discoverViaSignatureAgent, () => {
  beforeEach(() => {
    vi.useFakeTimers({ now: 1_800_000_000_000, toFake: ["Date"] });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("finds a key by its thumbprint, whatever kid the directory gives it", async () => {
    const transport = serving({ ...okp, kid: "label" }, ec, rsa, "junk", {
      kty: "oct",
      k: "c2VjcmV0",
    });
    const { lookup } = discovery(transport);
    for (const key of [okp, ec, rsa]) {
      const keyid = await calculateJwkThumbprint(key);
      expect(
        await lookup({ request, keyid, agent: `${AGENT}/` }),
      ).toMatchObject({ key, agent: DIRECTORY });
    }
    expect(
      await lookup({ request, keyid: "label", agent: AGENT }),
    ).toBeUndefined();
    expect(transport.calls.map((call) => call.url)).toStrictEqual([DIRECTORY]);
  });

  it("reads a jwks_uri as sent and leaves its query out of the identifier", async () => {
    const transport = serving(okp);
    const { lookup } = discovery(transport);
    const keyid = await calculateJwkThumbprint(okp);
    expect(
      await lookup({
        request,
        keyid,
        agent: `${AGENT}/keys.json?v=1#x`,
        agentType: "jwks_uri",
      }),
    ).toMatchObject({ agent: `${AGENT}/keys.json` });
    expect(transport.calls[0]?.url).toBe(`${AGENT}/keys.json?v=1`);
  });

  it.each<[string, string | undefined, string?]>([
    ["no agent", undefined],
    ["an invalid URL", "not a url"],
    ["plain http", "http://bots.example"],
    ["credentials in the URL", "https://a:b@bots.example"],
    ["a host outside the allow list", "https://evil.example"],
    ["a directory that is not an origin", `${AGENT}/keys.json`],
    ["a directory with a query", `${AGENT}/?a=1`],
    ["a type it does not support", AGENT, "cimd"],
  ])("finds no key for %s and never fetches", async (_, agent, agentType) => {
    const transport = serving(okp);
    expect(
      await discovery(transport).lookup({
        request,
        keyid: await calculateJwkThumbprint(okp),
        agent,
        ...(agentType === undefined ? {} : { agentType }),
      }),
    ).toBeUndefined();
    expect(transport.calls).toStrictEqual([]);
  });

  it.each<[string, () => Response]>([
    ["a non-object body", () => json(["k1"])],
    ["a body without a key list", () => json({ keys: "k1" })],
    ["a null body", () => json(null)],
    ["a 2xx other than 200", () => json({ keys: [okp] }, 203)],
    [
      "a redirect",
      () =>
        new Response(null, {
          status: 302,
          headers: { location: "https://evil.example/keys" },
        }),
    ],
  ])("finds no key in %s", async (_, reply) => {
    const init: (RequestInit | undefined)[] = [];
    const { lookup } = discoverViaSignatureAgent({
      allow: ["bots.example"],
      fetch: async (_input, options) => {
        init.push(options);
        return reply();
      },
    });
    expect(
      await lookup({
        request,
        keyid: await calculateJwkThumbprint(okp),
        agent: AGENT,
      }),
    ).toBeUndefined();
    expect(init.map((options) => options?.redirect)).toStrictEqual(["manual"]);
  });

  it("reuses a directory for its max-age, then drops a key that is gone", async () => {
    let keys: readonly unknown[] = [okp];
    const transport = fakeFetch(() =>
      json({ keys }, 200, { "cache-control": "max-age=600" }),
    );
    const { lookup } = discovery(transport);
    const input = {
      request,
      keyid: await calculateJwkThumbprint(okp),
      agent: AGENT,
    };
    expect(await lookup(input)).toBeDefined();
    keys = [ec];
    vi.setSystemTime(Date.now() + 599_000);
    expect(await lookup(input)).toBeDefined();
    expect(transport.calls).toHaveLength(1);
    vi.setSystemTime(Date.now() + 2000);
    expect(await lookup(input)).toBeUndefined();
    expect(transport.calls).toHaveLength(2);
  });

  it("looks for a new key again after a minute, not on every request", async () => {
    let keys: readonly unknown[] = [okp];
    const transport = fakeFetch(() => json({ keys }));
    const { lookup } = discovery(transport);
    const input = {
      request,
      keyid: await calculateJwkThumbprint(ec),
      agent: AGENT,
    };
    expect(await lookup(input)).toBeUndefined();
    keys = [okp, ec];
    expect(await lookup(input)).toBeUndefined();
    expect(transport.calls).toHaveLength(1);
    vi.setSystemTime(Date.now() + 61_000);
    expect(await lookup(input)).toBeDefined();
  });

  it("a failed fetch is retried and does not evict the cached directory", async () => {
    let status = 500;
    const transport = fakeFetch(() => json({ keys: [okp] }, status));
    const { lookup } = discovery(transport);
    const known = {
      request,
      keyid: await calculateJwkThumbprint(okp),
      agent: AGENT,
    };
    expect(await lookup(known)).toBeUndefined();
    status = 200;
    expect(await lookup(known)).toBeDefined();
    status = 500;
    vi.setSystemTime(Date.now() + 61_000);
    expect(await lookup({ ...known, keyid: "unknown" })).toBeUndefined();
    expect(await lookup(known)).toBeDefined();
    expect(transport.calls).toHaveLength(3);
  });

  it("shares one fetch between concurrent requests and keeps 100 directories", async () => {
    const transport = serving(okp);
    const { lookup } = discovery(transport);
    const keyid = await calculateJwkThumbprint(okp);
    const at = (index: number): Promise<unknown> =>
      Promise.resolve(
        lookup({
          request,
          keyid,
          agent: `${AGENT}/${String(index)}`,
          agentType: "jwks_uri",
        }),
      );
    await Promise.all([at(0), at(0), at(0)]);
    expect(transport.calls).toHaveLength(1);
    await Promise.all(Array.from({ length: 100 }, (_, index) => at(index + 1)));
    expect(transport.calls).toHaveLength(101);
    await at(100);
    expect(transport.calls).toHaveLength(101);
    await at(0);
    expect(transport.calls).toHaveLength(102);
  });
});
