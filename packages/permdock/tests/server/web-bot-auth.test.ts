import { beforeAll, describe, expect, it } from "vitest";

import type {
  WebBotAuthJwk,
  WebBotAuthKeyLookup,
  WebBotAuthOptions,
} from "../../src/server/web-bot-auth.ts";

import {
  InvalidSignatureError,
  invalidSignatureProblem,
  invalidSignatureResponse,
  verifyMessageSignature,
  webBotAuthVerifier,
} from "../../src/server/web-bot-auth.ts";

const NOW = 1_800_000_000;
const SIGNED_URL = "https://shop.example/api/items?page=2";

type Signer = {
  readonly jwk: WebBotAuthJwk;
  readonly sign: (data: Uint8Array) => Promise<Uint8Array>;
};

let ed: Signer;
let ec: Signer;

describe("web bot auth", () => {
  beforeAll(async () => {
    const edKeys = await crypto.subtle.generateKey("Ed25519", true, [
      "sign",
      "verify",
    ]);
    const ecKeys = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    ed = {
      jwk: {
        ...(await crypto.subtle.exportKey("jwk", edKeys.publicKey)),
        kid: "ed-key",
      },
      sign: async (data) =>
        new Uint8Array(
          // SAFETY: the verifier hands sign a freshly encoded signature base backed by an ArrayBuffer.
          await crypto.subtle.sign(
            "Ed25519",
            edKeys.privateKey,
            data as Uint8Array<ArrayBuffer>,
          ),
        ),
    };
    ec = {
      jwk: {
        ...(await crypto.subtle.exportKey("jwk", ecKeys.publicKey)),
        kid: "ec-key",
      },
      sign: async (data) =>
        new Uint8Array(
          await crypto.subtle.sign(
            { name: "ECDSA", hash: "SHA-256" },
            ecKeys.privateKey,
            // SAFETY: the verifier hands sign a freshly encoded signature base backed by an ArrayBuffer.
            data as Uint8Array<ArrayBuffer>,
          ),
        ),
    };
  });

  function base64(bytes: Uint8Array): string {
    let binary = "";
    for (const byte of bytes) {
      binary += String.fromCodePoint(byte);
    }
    return btoa(binary);
  }

  /** Builds an RFC 9421 signature base independently of the code under test. */
  function baseFor(
    request: Request,
    components: readonly string[],
    params: string,
  ): string {
    const url = new URL(request.url);
    const derived: Record<string, string> = {
      "@method": request.method,
      "@authority": url.host,
      "@path": url.pathname,
      "@query": url.search === "" ? "?" : url.search,
      "@target-uri": url.href,
      "@scheme": url.protocol.replace(":", ""),
      "@request-target": `${url.pathname}${url.search}`,
    };
    const lines = components.map(
      (name) =>
        `"${name}": ${derived[name] ?? request.headers.get(name) ?? ""}`,
    );
    const inner = `(${components.map((name) => `"${name}"`).join(" ")})${params}`;
    lines.push(`"@signature-params": ${inner}`);
    return lines.join("\n");
  }

  async function signed(
    signer: Signer,
    input: {
      readonly components?: readonly string[];
      readonly params?: string;
      readonly headers?: Record<string, string>;
      readonly label?: string;
    } = {},
  ): Promise<Request> {
    const components = input.components ?? ["@method", "@authority", "@path"];
    const params =
      input.params ??
      `;created=${NOW};keyid="${String(signer.jwk.kid)}";tag="web-bot-auth"`;
    const label = input.label ?? "sig1";
    const unsigned = new Request(
      SIGNED_URL,
      input.headers === undefined ? {} : { headers: input.headers },
    );
    const signature = await signer.sign(
      new TextEncoder().encode(baseFor(unsigned, components, params)),
    );
    const inner = `(${components.map((name) => `"${name}"`).join(" ")})${params}`;
    return new Request(SIGNED_URL, {
      headers: {
        ...input.headers,
        "Signature-Input": `${label}=${inner}`,
        Signature: `${label}=:${base64(signature)}:`,
      },
    });
  }

  function options(
    keys: WebBotAuthOptions["keys"],
    extra: Partial<WebBotAuthOptions> = {},
  ): WebBotAuthOptions {
    return { keys, now: () => ({ epochMilliseconds: NOW * 1000 }), ...extra };
  }

  async function detailOf(promise: Promise<unknown>): Promise<string> {
    const error: unknown = await promise.then(
      () => undefined,
      (thrown: unknown) => thrown,
    );
    if (!(error instanceof InvalidSignatureError)) {
      throw new TypeError(
        `expected InvalidSignatureError, got ${String(error)}`,
      );
    }
    expect(error.response.status).toBe(403);
    // SAFETY: invalidSignatureProblem always writes a Problem Details object.
    const body = (await error.response.json()) as { readonly detail: string };
    return body.detail;
  }

  describe(webBotAuthVerifier, () => {
    it("verifies Ed25519 and ECDSA P-256 signatures over every derived component", async () => {
      const components = [
        "@method",
        "@authority",
        "@path",
        "@query",
        "@target-uri",
        "@scheme",
        "@request-target",
        "user-agent",
      ];
      const headers = { "user-agent": "Bot/1.0" };
      for (const signer of [ed, ec]) {
        const request = await signed(signer, { components, headers });
        expect(
          await webBotAuthVerifier(options(() => signer.jwk)).verify(request),
        ).toStrictEqual({
          id: signer.jwk.kid,
          kind: "web-bot-auth",
          keyid: signer.jwk.kid,
        });
      }
    });

    it("honours an explicit alg and a key lookup object", async () => {
      const request = await signed(ec, {
        params: `;created=${NOW};keyid="ec-key";alg="ecdsa-p256-sha256";tag="web-bot-auth"`,
      });
      expect(
        await webBotAuthVerifier(options({ lookup: () => ec.jwk })).verify(
          request,
        ),
      ).toMatchObject({ id: "ec-key" });
    });

    it("skips verification when off or absent, and requires a signature when asked", async () => {
      const bare = new Request(SIGNED_URL);
      expect(await webBotAuthVerifier(undefined).verify(bare)).toBeUndefined();
      expect(
        await webBotAuthVerifier(
          options(() => undefined, { verify: false }),
        ).verify(await signed(ed)),
      ).toBeUndefined();
      expect(
        await webBotAuthVerifier(options(() => ed.jwk)).verify(bare),
      ).toBeUndefined();
      expect(
        await detailOf(
          webBotAuthVerifier(options(() => ed.jwk, { required: true })).verify(
            bare,
          ),
        ),
      ).toBe("Signature-Input is required");
    });

    it.each<[string, Record<string, string>, string]>([
      [
        "an unparsable Signature-Input",
        { "Signature-Input": "garbage", Signature: "sig1=:AA==:" },
        "Signature-Input could not be parsed",
      ],
      [
        "a Signature-Input without a list",
        { "Signature-Input": 'sig1="x"', Signature: "sig1=:AA==:" },
        "Signature-Input could not be parsed",
      ],
      [
        "an unclosed component list",
        { "Signature-Input": 'sig1=("@method"', Signature: "sig1=:AA==:" },
        "Signature-Input could not be parsed",
      ],
      [
        "an unquoted component",
        { "Signature-Input": "sig1=(@method)", Signature: "sig1=:AA==:" },
        "Signature-Input could not be parsed",
      ],
      [
        "a half-quoted component",
        { "Signature-Input": 'sig1=("@method)', Signature: "sig1=:AA==:" },
        "Signature-Input could not be parsed",
      ],
      [
        "no Signature header",
        {
          "Signature-Input": `sig1=("@authority");created=${NOW};tag="web-bot-auth"`,
        },
        "Signature-Input could not be parsed",
      ],
      [
        "a Signature for another label",
        {
          "Signature-Input": `sig1=("@authority");created=${NOW};tag="web-bot-auth"`,
          Signature: "sig2=:AA==:",
        },
        "Signature could not be parsed",
      ],
      [
        "a Signature that is not a byte sequence",
        {
          "Signature-Input": `sig1=("@authority");created=${NOW};tag="web-bot-auth"`,
          Signature: 'sig1="AA=="',
        },
        "Signature could not be parsed",
      ],
      [
        "a Signature with bad base64",
        {
          "Signature-Input": `sig1=("@authority");created=${NOW};tag="web-bot-auth"`,
          Signature: "sig1=:!!!:",
        },
        "Signature could not be parsed",
      ],
      [
        "a missing created",
        {
          "Signature-Input": 'sig1=("@authority");keyid="k";tag="web-bot-auth"',
          Signature: "sig1=:AA==:",
        },
        "Signature-Input created is required",
      ],
      [
        "a non-numeric created",
        {
          "Signature-Input":
            'sig1=("@authority");created=soon;keyid="k";tag="web-bot-auth"',
          Signature: "sig1=:AA==:",
        },
        "Signature-Input created is required",
      ],
      [
        "a future created",
        {
          "Signature-Input": `sig1=("@authority");created=${NOW + 61};keyid="k";tag="web-bot-auth"`,
          Signature: "sig1=:AA==:",
        },
        "Signature-Input created is in the future",
      ],
      [
        "an old created",
        {
          "Signature-Input": `sig1=("@authority");created=${NOW - 301};keyid="k";tag="web-bot-auth"`,
          Signature: "sig1=:AA==:",
        },
        "Signature-Input created is too old",
      ],
      [
        "a past expires",
        {
          "Signature-Input": `sig1=("@authority");created=${NOW};expires=${NOW - 1};keyid="k";tag="web-bot-auth"`,
          Signature: "sig1=:AA==:",
        },
        "Signature-Input expires is in the past",
      ],
      [
        "no keyid",
        {
          "Signature-Input": `sig1=("@authority");created=${NOW};tag="web-bot-auth"`,
          Signature: "sig1=:AA==:",
        },
        "Signature-Input keyid is required",
      ],
      [
        "an unterminated quoted keyid",
        {
          "Signature-Input": `sig1=("@authority");created=${NOW};keyid="k`,
          Signature: "sig1=:AA==:",
        },
        "Signature-Input could not be parsed",
      ],
    ])("rejects %s", async (_label, headers, detail) => {
      const request = new Request(SIGNED_URL, { headers });
      expect(
        await detailOf(
          webBotAuthVerifier(options(() => ed.jwk)).verify(request),
        ),
      ).toBe(detail);
    });

    it("rejects a failing or empty key lookup", async () => {
      const request = await signed(ed);
      expect(
        await detailOf(
          webBotAuthVerifier(
            options(() => {
              throw new Error("directory down");
            }),
          ).verify(request),
        ),
      ).toBe("Web Bot Auth key lookup failed");
      expect(
        await detailOf(
          webBotAuthVerifier(options(() => undefined)).verify(request),
        ),
      ).toBe("Web Bot Auth key was not found");
    });

    it("rejects an unknown derived component or a missing header", async () => {
      const edKey: WebBotAuthKeyLookup = () => ed.jwk;
      for (const component of ["@status", "x-missing"]) {
        const request = new Request(SIGNED_URL, {
          headers: {
            "Signature-Input": `sig1=("@authority" "${component}");created=${NOW};keyid="ed-key";tag="web-bot-auth"`,
            Signature: "sig1=:AA==:",
          },
        });
        expect(
          await detailOf(webBotAuthVerifier(options(edKey)).verify(request)),
        ).toBe("signed components could not be covered");
      }
    });

    it("rejects a key whose algorithm it cannot infer", async () => {
      const request = await signed(ed);
      for (const jwk of [
        { kty: "RSA", kid: "ed-key" },
        { kty: "OKP", crv: "X25519", kid: "ed-key" },
        { kty: "EC", crv: "P-384", kid: "ed-key" },
      ]) {
        expect(
          await detailOf(
            webBotAuthVerifier(options(() => jwk)).verify(request),
          ),
        ).toBe("signature algorithm is not supported");
      }
    });

    it.each<[string, () => Promise<Request>, () => WebBotAuthJwk]>([
      [
        "a tampered request",
        async () => {
          const good = await signed(ed);
          return new Request("https://other.example/api/items", {
            headers: good.headers,
          });
        },
        () => ed.jwk,
      ],
      ["the wrong key", () => signed(ed), () => ({ ...ec.jwk, kid: "ed-key" })],
      [
        "an unsupported explicit alg",
        () =>
          signed(ed, {
            params: `;created=${NOW};keyid="ed-key";alg="rsa-pss-sha512";tag="web-bot-auth"`,
          }),
        () => ed.jwk,
      ],
      [
        "an ECDSA key named as ed25519",
        () =>
          signed(ec, {
            params: `;created=${NOW};keyid="ec-key";alg="ed25519";tag="web-bot-auth"`,
          }),
        () => ec.jwk,
      ],
      [
        "an Ed25519 key named as ECDSA",
        () =>
          signed(ed, {
            params: `;created=${NOW};keyid="ed-key";alg="ecdsa-p256-sha256";tag="web-bot-auth"`,
          }),
        () => ed.jwk,
      ],
    ])("rejects %s", async (_label, request, key) => {
      expect(
        await detailOf(
          webBotAuthVerifier(options(key)).verify(await request()),
        ),
      ).toBe("HTTP Message Signature did not verify");
    });

    it("accepts a signature whose expiry is still ahead and ignores parameters it does not know", async () => {
      const request = await signed(ed, {
        params: `;created=${NOW};expires=${NOW + 60};keyid="ed-key";nonce;tag="web-bot-auth"`,
      });
      expect(
        await webBotAuthVerifier(options(() => ed.jwk)).verify(request),
      ).toMatchObject({ id: "ed-key" });
    });

    it("passes the Signature-Agent for the signature label to the lookup", async () => {
      const agents: (string | undefined)[] = [];
      const lookup: WebBotAuthOptions["keys"] = ({ agent }) => {
        agents.push(agent);
        return ed.jwk;
      };
      for (const header of [
        '"https://bots.example"',
        'other="https://x.example", sig1="https://bots.example/jwks"',
        'sig1="https://bots.example/jwks";type=jwks_uri',
        'first="https://first.example"',
        "sig1=https://plain.example",
        "garbage",
        'sig1="broken',
        'sig1=("https://list.example")',
        'sig1="https://bots.example";type="directory"',
      ]) {
        const request = await signed(ed, {
          components: ["@method", "@authority", "@path", "signature-agent"],
          headers: { "Signature-Agent": header },
        });
        await webBotAuthVerifier(options(lookup)).verify(request);
      }
      expect(agents).toStrictEqual([
        "https://bots.example",
        "https://bots.example/jwks",
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
      ]);
    });
  });

  describe("the Web Bot Auth profile", () => {
    it.each<[string, Parameters<typeof signed>[1], string]>([
      [
        "no tag",
        { params: `;created=${NOW};keyid="ed-key"` },
        'Signature-Input tag must be "web-bot-auth"',
      ],
      [
        "another tag",
        { params: `;created=${NOW};keyid="ed-key";tag="other"` },
        'Signature-Input tag must be "web-bot-auth"',
      ],
      [
        "@authority not covered",
        { components: ["@method", "@path"] },
        "Signature-Input must cover @authority or @target-uri",
      ],
      [
        "Signature-Agent sent but not covered",
        { headers: { "Signature-Agent": '"https://bots.example"' } },
        "Signature-Input must cover signature-agent",
      ],
    ])("rejects a signature with %s", async (_label, input, detail) => {
      const request = await signed(ed, input);
      expect(
        await detailOf(
          webBotAuthVerifier(options(() => ed.jwk)).verify(request),
        ),
      ).toBe(detail);
    });

    it("@target-uri alone binds the signature to this origin too", async () => {
      const request = await signed(ed, { components: ["@target-uri"] });
      expect(
        await webBotAuthVerifier(options(() => ed.jwk)).verify(request),
      ).toBeDefined();
    });

    it("picks the signature by tag and label, and one that fails does not hide one that verifies", async () => {
      const good = await signed(ed, { label: "bot" });
      const input = String(good.headers.get("Signature-Input"));
      const signature = String(good.headers.get("Signature"));
      const other = `proxy=("@method");created=${NOW};keyid="p"`;
      const stale = `old=("@authority");created=1;keyid="ed-key";tag="web-bot-auth"`;
      const send = (
        signatureInput: string,
        signatures: string,
      ): Promise<unknown> =>
        webBotAuthVerifier(options(() => ed.jwk)).verify(
          new Request(SIGNED_URL, {
            headers: {
              "Signature-Input": signatureInput,
              Signature: signatures,
            },
          }),
        );
      expect(
        await send(
          `${other}, ${stale}, ${input}`,
          `proxy=:AA==:, old=:AA==:, ${signature}`,
        ),
      ).toMatchObject({ keyid: "ed-key" });
      expect(
        await detailOf(send(`${other}, ${stale}`, "proxy=:AA==:, old=:AA==:")),
      ).toBe("Signature-Input created is too old");
    });

    it("checks at most five tagged signatures", async () => {
      const good = await signed(ed, { label: "last" });
      const bad = Array.from({ length: 5 }, (_, index) => `s${String(index)}`);
      const request = new Request(SIGNED_URL, {
        headers: {
          "Signature-Input": [
            ...bad.map(
              (label) =>
                `${label}=("@authority");created=${NOW};keyid="k";tag="web-bot-auth"`,
            ),
            good.headers.get("Signature-Input"),
          ].join(", "),
          Signature: [
            ...bad.map((label) => `${label}=:AA==:`),
            good.headers.get("Signature"),
          ].join(", "),
        },
      });
      expect(
        await detailOf(
          webBotAuthVerifier(options(() => ed.jwk)).verify(request),
        ),
      ).toBe("HTTP Message Signature did not verify");
    });

    it("names the actor by the URL only when the lookup read the key there", async () => {
      const request = await signed(ed, {
        components: ["@authority", "signature-agent"],
        headers: { "Signature-Agent": '"https://bots.example"' },
      });
      const actorOf = (keys: WebBotAuthOptions["keys"]): Promise<unknown> =>
        webBotAuthVerifier(options(keys)).verify(request);
      expect(await actorOf(() => ed.jwk)).toMatchObject({ id: "ed-key" });
      expect(
        await actorOf(() => ({ key: ed.jwk, agent: "https://bots.example" })),
      ).toStrictEqual({
        id: "https://bots.example",
        kind: "web-bot-auth",
        keyid: "ed-key",
      });
    });

    it("verifyMessageSignature checks RFC 9421 alone", async () => {
      const request = await signed(ed, {
        components: ["@method", "@path"],
        params: `;created=${NOW};keyid="ed-key"`,
        headers: { "Signature-Agent": '"https://bots.example"' },
      });
      expect(
        await verifyMessageSignature(
          request,
          options(() => ed.jwk),
        ),
      ).toStrictEqual({ id: "ed-key", kind: "web-bot-auth", keyid: "ed-key" });
    });
  });

  describe("invalid signature helpers", () => {
    it("answers a 403 Problem Details only for InvalidSignatureError", async () => {
      const response = invalidSignatureProblem("bad");
      const error = new InvalidSignatureError(response);
      expect(invalidSignatureResponse(error)).toBe(response);
      expect(invalidSignatureResponse(new Error("other"))).toBeUndefined();
      expect({
        status: response.status,
        body: await response.json(),
      }).toMatchObject({
        status: 403,
        body: { title: "Invalid signature", detail: "bad", status: 403 },
      });
    });
  });
});
