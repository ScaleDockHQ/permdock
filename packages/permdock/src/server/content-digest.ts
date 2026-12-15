import { encodeBase64 } from "./base64.ts";
import { parseDictionary } from "./structured-fields.ts";

async function digestOf(hash: string, body: ArrayBuffer): Promise<string> {
  return encodeBase64(new Uint8Array(await crypto.subtle.digest(hash, body)));
}

/** The RFC 9530 `Content-Digest` of the body, or nothing without a body. */
export async function contentDigest(
  request: Request,
): Promise<string | undefined> {
  return request.body === null
    ? undefined
    : `sha-256=:${await digestOf("SHA-256", await request.clone().arrayBuffer())}:`;
}

const HASHES: ReadonlyMap<string, string> = new Map([
  ["sha-256", "SHA-256"],
  ["sha-512", "SHA-512"],
]);

/**
 * Whether the `Content-Digest` of a request names its body: at least one
 * `sha-256` or `sha-512` member, and every one of them correct. Other
 * algorithms are ignored (RFC 9530 section 5). Reads a clone of the body.
 */
export async function contentDigestMatches(request: Request): Promise<boolean> {
  const members = parseDictionary(request.headers.get("Content-Digest") ?? "");
  const known = [...(members ?? [])].flatMap(([name, member]) => {
    const hash = HASHES.get(name);
    return hash === undefined ? [] : [{ hash, member }];
  });
  if (known.length === 0) {
    return false;
  }
  const body = await request.clone().arrayBuffer();
  const matches = await Promise.all(
    known.map(
      async ({ hash, member }) =>
        "bare" in member &&
        member.bare.value instanceof Uint8Array &&
        encodeBase64(member.bare.value) === (await digestOf(hash, body)),
    ),
  );
  return matches.every(Boolean);
}
