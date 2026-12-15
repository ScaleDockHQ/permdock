import { SignJWT, exportJWK, generateKeyPair } from "jose";

import { bytesToBase64Url, sha256 } from "../../src/core/sha256.ts";
import { encodeBase64 } from "../../src/server/base64.ts";
import { importSigningKey } from "../../src/server/message-signature.ts";

type Jwk = { readonly kty: string } & Readonly<Record<string, unknown>>;
export type Pair = {
  readonly privateKey: CryptoKey;
  readonly publicJwk: Jwk;
  readonly privateJwk: Jwk;
};

export async function keyPair(): Promise<Pair> {
  const { privateKey, publicKey } = await generateKeyPair("ES256", {
    extractable: true,
  });
  const jwk = async (key: CryptoKey): Promise<Jwk> => ({
    ...(await exportJWK(key)),
    kty: "EC",
  });
  return {
    privateKey,
    publicJwk: await jwk(publicKey),
    privateJwk: await jwk(privateKey),
  };
}

export const digest = (value: string): string =>
  bytesToBase64Url(sha256(value));

export const seconds = (): number => Math.floor(Date.now() / 1000);

export function sign(
  pair: Pair,
  header: Readonly<Record<string, unknown>>,
  claims: Readonly<Record<string, unknown>>,
): Promise<string> {
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: "ES256", ...header })
    .sign(pair.privateKey);
}

/** A request with a Workload Identity Token and the proof `input` describes. */
export async function signed(
  pair: Pair,
  request: Request,
  components: readonly string[],
  parameters: string,
): Promise<Request> {
  const { parseSignatureInput, signatureBase } =
    await import("../../src/server/message-signature.ts");
  const input = `sig1=(${components.map((name) => `"${name}"`).join(" ")})${parameters}`;
  const [signature] = parseSignatureInput(input) ?? [];
  const base =
    signature === undefined ? undefined : signatureBase(request, signature);
  if (base === undefined) {
    throw new Error(`cannot sign ${input}`);
  }
  const { sign: signBytes } = await importSigningKey(pair.privateJwk);
  const out = request.clone();
  out.headers.append("Signature-Input", input);
  out.headers.append(
    "Signature",
    `sig1=:${encodeBase64(await signBytes(base))}:`,
  );
  return out;
}
