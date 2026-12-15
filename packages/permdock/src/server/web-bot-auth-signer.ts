import type { Instant } from "../core/time.ts";
import type { WebBotAuthJwk } from "./web-bot-auth.ts";

import { compact } from "../core/compact.ts";
import { secondsAt } from "../core/time.ts";
import {
  importSigningKey,
  parseSignatureInput,
  signatureBase,
} from "./message-signature.ts";
import { thumbprintOf } from "./signature-directory.ts";
import { WEB_BOT_AUTH_TAG } from "./web-bot-auth.ts";

const LABEL = "sig1";
const DEFAULT_TTL = 60;
/** Section 5.2 recommends at most 24 hours between `created` and `expires`. */
const MAX_TTL = 86_400;
const NONCE_BYTES = 32;

export type WebBotAuthSignerOptions = {
  /** A private Ed25519 or P-256 JWK. Keep it in a secret store. */
  readonly key: WebBotAuthJwk;
  /** The `https` URL that serves `jwks`; a verifier knows you by it. */
  readonly agent: string;
  /** Seconds a signature is valid; 60 when absent, at most a day. */
  readonly ttl?: number;
  /** The clock; defaults to the system clock. */
  readonly now?: () => Instant;
  /** What `fetch` sends with; defaults to the global `fetch`. */
  readonly fetch?: typeof fetch;
};

export type WebBotAuthSigner = {
  /** The public key set to serve at `agent`. */
  readonly jwks: { readonly keys: readonly WebBotAuthJwk[] };
  /** A copy of `request` with the signature fields. */
  readonly sign: (request: Request) => Promise<Request>;
  /** `fetch` that signs each request; pass it where an API takes a `fetch`. */
  readonly fetch: typeof fetch;
};

function agentUrl(agent: string): string {
  const url = URL.parse(agent);
  if (
    url?.protocol !== "https:" ||
    url.username !== "" ||
    url.password !== "" ||
    url.hash !== ""
  ) {
    throw new TypeError(
      "PermDock: a Web Bot Auth agent must be an https URL without credentials or a fragment",
    );
  }
  return url.href;
}

function publicJwk(key: WebBotAuthJwk, kid: string): WebBotAuthJwk {
  return Object.freeze(
    compact<WebBotAuthJwk>({
      kty: key.kty,
      crv: key.crv,
      x: key["x"],
      y: key["y"],
      kid,
      use: "sig",
    }),
  );
}

const base64 = (bytes: Uint8Array): string =>
  btoa(String.fromCodePoint(...bytes));

/** The RFC 9530 `Content-Digest` of the body, or nothing without a body. */
async function contentDigest(request: Request): Promise<string | undefined> {
  if (request.body === null) {
    return undefined;
  }
  const hash = await crypto.subtle.digest(
    "SHA-256",
    await request.clone().arrayBuffer(),
  );
  return `sha-256=:${base64(new Uint8Array(hash))}:`;
}

/**
 * Signs outbound requests as a Web Bot Auth agent
 * (draft-ietf-webbotauth-httpsig-protocol-01): the method, the target and the
 * digest of the body, so a copied signature is good for that one request until
 * it expires.
 */
export function webBotAuthSigner(
  options: WebBotAuthSignerOptions,
): WebBotAuthSigner {
  const agent = agentUrl(options.agent);
  const keyid = thumbprintOf(options.key);
  if (keyid === undefined || typeof options.key["d"] !== "string") {
    throw new TypeError(
      "PermDock: webBotAuthSigner needs a private Ed25519 or P-256 JWK",
    );
  }
  const ttl = options.ttl ?? DEFAULT_TTL;
  if (!Number.isSafeInteger(ttl) || ttl < 1 || ttl > MAX_TTL) {
    throw new RangeError(
      `PermDock: ttl must be between 1 and ${String(MAX_TTL)} seconds`,
    );
  }
  const signing = importSigningKey(options.key);
  // A bad key is reported by the first `sign`, not as an unhandled rejection.
  signing.catch(() => undefined);

  async function sign(request: Request): Promise<Request> {
    if (request.headers.has("Signature-Input")) {
      throw new TypeError("PermDock: the request already has a signature");
    }
    const { alg, sign: signBytes } = await signing;
    const signed = request.clone();
    const digest = await contentDigest(signed);
    const components = [
      `"@method"`,
      `"@authority"`,
      `"@target-uri"`,
      `"signature-agent";key="${LABEL}"`,
    ];
    signed.headers.set("Signature-Agent", `${LABEL}="${agent}"`);
    if (digest !== undefined) {
      signed.headers.set("Content-Digest", digest);
      components.push(`"content-digest"`);
    }
    const created = secondsAt(options.now?.());
    const nonce = base64(crypto.getRandomValues(new Uint8Array(NONCE_BYTES)));
    const input = `${LABEL}=(${components.join(" ")});created=${String(created)};expires=${String(created + ttl)};keyid="${keyid}";alg="${alg}";nonce="${nonce}";tag="${WEB_BOT_AUTH_TAG}"`;
    const [signature] = parseSignatureInput(input) ?? [];
    const base =
      signature === undefined ? undefined : signatureBase(signed, signature);
    if (base === undefined) {
      throw new TypeError("PermDock: the request cannot be signed");
    }
    signed.headers.set("Signature-Input", input);
    signed.headers.set(
      "Signature",
      `${LABEL}=:${base64(await signBytes(base))}:`,
    );
    return signed;
  }

  return Object.freeze({
    jwks: Object.freeze({
      keys: Object.freeze([publicJwk(options.key, keyid)]),
    }),
    sign,
    fetch: async (
      ...[input, init]: Parameters<typeof fetch>
    ): Promise<Response> => {
      const send = options.fetch ?? globalThis.fetch;
      return send(await sign(new Request(input, init)));
    },
  });
}
