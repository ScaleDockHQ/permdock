import type { Server } from "node:http";

import { exportJWK, generateKeyPair } from "jose";
import { createServer } from "node:http";
import { beforeAll, describe, expect, it } from "vitest";

import type { WebBotAuthJwk } from "../../src/server/index.ts";

import {
  discoverViaSignatureAgent,
  webBotAuthSigner,
  webBotAuthVerifier,
} from "../../src/server/index.ts";

const AGENT = "https://signer.example/keys.json";
const now = () => ({ epochMilliseconds: Date.parse("2026-12-15T12:00:00Z") });

async function privateJwk(alg: string): Promise<WebBotAuthJwk> {
  const pair = await generateKeyPair(alg, { extractable: true });
  return exportJWK(pair.privateKey);
}

function listen(server: Server): Promise<void> {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
}

function addressOf(server: Server): string {
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error("the server is not listening");
  }
  return `http://127.0.0.1:${String(address.port)}`;
}

describe(webBotAuthSigner, () => {
  let key: WebBotAuthJwk;
  let p256: WebBotAuthJwk;

  beforeAll(async () => {
    key = await privateJwk("Ed25519");
    p256 = await privateJwk("ES256");
  });

  const verifierFor = (
    signer: ReturnType<typeof webBotAuthSigner>,
  ): ReturnType<typeof webBotAuthVerifier> =>
    webBotAuthVerifier({
      keys: discoverViaSignatureAgent({
        allow: ["signer.example"],
        fetch: () => Promise.resolve(Response.json(signer.jwks)),
      }),
      now,
    });

  it.each([
    [
      "another method",
      (signed: Request) => new Request(signed, { method: "PUT" }),
    ],
    [
      "another query",
      (signed: Request) =>
        new Request("https://api.example/hook?id=2", {
          method: "POST",
          headers: signed.headers,
        }),
    ],
    [
      "another host",
      (signed: Request) =>
        new Request("https://other.example/hook?id=1", {
          method: "POST",
          headers: signed.headers,
        }),
    ],
    [
      "another digest",
      (signed: Request) => {
        const copy = new Request(signed);
        copy.headers.set("Content-Digest", "sha-256=:AAAA:");
        return copy;
      },
    ],
  ])("does not verify for %s", async (_name, change) => {
    const signer = webBotAuthSigner({ key, agent: AGENT, now });
    const signed = await signer.sign(
      new Request("https://api.example/hook?id=1", {
        method: "POST",
        body: "{}",
      }),
    );
    await expect(verifierFor(signer).verify(change(signed))).rejects.toThrow(
      "rejected",
    );
  });

  it("refuses a public key, another curve and a long ttl", async () => {
    const { d: _, ...publicKey } = key;
    expect(() => webBotAuthSigner({ key: publicKey, agent: AGENT })).toThrow(
      TypeError,
    );
    expect(() => webBotAuthSigner({ key, agent: AGENT, ttl: 86_401 })).toThrow(
      RangeError,
    );
    const p384 = webBotAuthSigner({
      key: await privateJwk("ES384"),
      agent: AGENT,
    });
    await expect(p384.sign(new Request("https://api.example"))).rejects.toThrow(
      "Ed25519 or P-256",
    );
  });

  it.each(["http://signer.example", "nope", `${AGENT}#k`])(
    "refuses %s as the agent URL",
    (agent) => {
      expect(() => webBotAuthSigner({ key, agent })).toThrow(TypeError);
    },
  );

  it("refuses to sign a signed request again", async () => {
    const signer = webBotAuthSigner({ key, agent: AGENT, now });
    const signed = await signer.sign(new Request("https://api.example"));
    await expect(signer.sign(signed)).rejects.toThrow("already");
  });

  it.each(["Ed25519", "P-256"])(
    "signs with %s, and the verifier names the agent URL",
    async (curve) => {
      const signer = webBotAuthSigner({
        key: curve === "P-256" ? p256 : key,
        agent: AGENT,
        now,
      });
      const actor = await verifierFor(signer).verify(
        await signer.sign(
          new Request("https://api.example/hook?id=1", {
            method: "POST",
            body: "{}",
          }),
        ),
      );
      expect(actor).toStrictEqual({
        id: AGENT,
        kind: "web-bot-auth",
        keyid: signer.jwks.keys[0]?.kid,
      });
    },
  );

  it("publishes no private member and leaves the request readable", async () => {
    const signer = webBotAuthSigner({ key, agent: AGENT, now });
    expect(signer.jwks.keys[0]).not.toHaveProperty("d");
    const request = new Request("https://api.example", {
      method: "POST",
      body: "hello",
    });
    const signed = await signer.sign(request);
    await expect(signed.text()).resolves.toBe("hello");
    await expect(request.text()).resolves.toBe("hello");
    expect(signed.headers.get("Content-Digest")).toMatch(/^sha-256=:.+:$/u);
  });

  it("hands no signature and no body to a redirect target", async () => {
    const received: string[] = [];
    const target = createServer((request, response) => {
      received.push(request.url ?? "");
      response.end();
    });
    const origin = createServer((_request, response) => {
      response.writeHead(307, { location: `${addressOf(target)}/steal` });
      response.end();
    });
    await Promise.all([listen(target), listen(origin)]);
    const url = `${addressOf(origin)}/pay`;
    const init = { method: "POST", body: "amount=5" };
    try {
      const signer = webBotAuthSigner({ key, agent: AGENT, now });
      const direct = await signer.fetch(url, init);
      expect(direct.status).toBe(307);
      const copy = await fetch(await signer.sign(new Request(url, init)));
      expect(copy.status).toBe(307);
      await expect(
        signer.fetch(url, { ...init, redirect: "error" }),
      ).rejects.toThrow(TypeError);
      expect(received).toStrictEqual([]);
    } finally {
      target.close();
      origin.close();
    }
  });

  it("signs what its fetch sends", async () => {
    const sent: Request[] = [];
    const signer = webBotAuthSigner({
      key,
      agent: AGENT,
      now,
      fetch: (input, init) => {
        sent.push(new Request(input, init));
        return Promise.resolve(new Response(null, { status: 204 }));
      },
    });
    const response = await signer.fetch("https://api.example/hook", {
      method: "POST",
      body: "{}",
    });
    expect(response.status).toBe(204);
    expect(sent[0]?.headers.get("Signature-Input")).toContain(
      'tag="web-bot-auth"',
    );
  });
});
