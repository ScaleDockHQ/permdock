import type { JsonWebKeySet } from "../../src/jwt/index.ts";
import type { Pair } from "./workload-kit.ts";

import { encodeBase64 } from "../../src/server/base64.ts";
import { digest, seconds, sign } from "./workload-kit.ts";

type Json = Readonly<Record<string, unknown>>;

export const ISSUER = "https://registry.example";
export const VCT = "https://registry.example/medical-licence";
export const NONCE = "n-0S6_WzA2Mj";
export const AUDIENCE = "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk";
export const STATUS_URI = "https://registry.example/status/1";

export const jwks = (pair: Pair): JsonWebKeySet => ({
  keys: [{ ...pair.publicJwk, kid: "i1" }],
});

const base64Url = (bytes: Uint8Array): string =>
  encodeBase64(bytes)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");

/** An encoded disclosure: `[salt, name, value]` or `[salt, value]`. */
export const disclose = (...parts: readonly unknown[]): string =>
  base64Url(
    new TextEncoder().encode(JSON.stringify([crypto.randomUUID(), ...parts])),
  );

export type Credential = {
  readonly jwt: string;
  readonly disclosures: readonly string[];
};

/** An issued credential whose `hidden` claims can be disclosed one by one. */
export async function issue(
  issuer: Pair,
  holder: Pair,
  change: {
    readonly claims?: Json;
    readonly header?: Json;
    readonly hidden?: Json;
  } = {},
): Promise<Credential> {
  const disclosures = Object.entries(
    change.hidden ?? { profession: "physician", name: "Zoë" },
  ).map(([name, value]) => disclose(name, value));
  return {
    disclosures,
    jwt: await sign(
      issuer,
      { typ: "dc+sd-jwt", kid: "i1", ...change.header },
      {
        iss: ISSUER,
        vct: VCT,
        iat: seconds() - 100,
        exp: seconds() + 3600,
        cnf: { jwk: holder.publicJwk },
        _sd_alg: "sha-256",
        _sd: [...disclosures.map(digest), digest("a decoy")],
        ...change.claims,
      },
    ),
  };
}

/** What a wallet sends: the credential with a Key Binding JWT. */
export async function present(
  holder: Pair,
  credential: Credential,
  change: { readonly claims?: Json; readonly header?: Json } = {},
): Promise<string> {
  const presented = `${[credential.jwt, ...credential.disclosures].join("~")}~`;
  return `${presented}${await sign(
    holder,
    { typ: "kb+jwt", ...change.header },
    {
      iat: seconds(),
      aud: AUDIENCE,
      nonce: NONCE,
      sd_hash: digest(presented),
      ...change.claims,
    },
  )}`;
}

/** A Status List Token whose list holds `statuses`, packed at `bits` each. */
export async function statusToken(
  issuer: Pair,
  statuses: readonly number[],
  bits: number,
  change: { readonly claims?: Json; readonly header?: Json } = {},
): Promise<string> {
  const perByte = 8 / bits;
  const bytes = new Uint8Array(Math.ceil(statuses.length / perByte));
  for (const [index, status] of statuses.entries()) {
    const at = Math.floor(index / perByte);
    bytes[at] = (bytes[at] ?? 0) + status * 2 ** ((index % perByte) * bits);
  }
  const compressed = await new Response(
    new Blob([bytes]).stream().pipeThrough(new CompressionStream("deflate")),
  ).arrayBuffer();
  return sign(
    issuer,
    { typ: "statuslist+jwt", kid: "i1", ...change.header },
    {
      sub: STATUS_URI,
      iat: seconds(),
      exp: seconds() + 3600,
      ttl: 600,
      status_list: { bits, lst: base64Url(new Uint8Array(compressed)) },
      ...change.claims,
    },
  );
}
