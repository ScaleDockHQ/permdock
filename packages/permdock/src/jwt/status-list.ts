import type { JwtClaims } from "../core/interfaces.ts";

import { isRecord } from "../core/compact.ts";
import { decodeBase64 } from "../server/base64.ts";

/** Decompressed bytes of a Status List; more is refused. */
const MAX_LIST_BYTES = 8_388_608;

export type StatusReference = { readonly uri: string; readonly index: number };

export type StatusList = { readonly bits: number; readonly bytes: Uint8Array };

/** The bytes of an unpadded base64url value, else `undefined`. */
export function base64UrlBytes(
  value: string,
): Uint8Array<ArrayBuffer> | undefined {
  return /^[\w-]*$/u.test(value)
    ? decodeBase64(
        value
          .replaceAll("-", "+")
          .replaceAll("_", "/")
          .padEnd(Math.ceil(value.length / 4) * 4, "="),
      )
    : undefined;
}

/**
 * The `status` claim of a credential (Token Status List section 6.2).
 * `undefined` for any other mechanism, which the caller refuses.
 */
export function statusReference(status: unknown): StatusReference | undefined {
  const list = isRecord(status) ? status["status_list"] : undefined;
  const { idx: index, uri } = isRecord(list) ? list : {};
  return typeof index === "number" &&
    Number.isSafeInteger(index) &&
    index >= 0 &&
    typeof uri === "string" &&
    URL.parse(uri)?.protocol === "https:"
    ? { uri, index }
    : undefined;
}

async function inflate(
  compressed: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array | undefined> {
  const stream = new Blob([compressed])
    .stream()
    .pipeThrough(new DecompressionStream("deflate"));
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of stream) {
    size += chunk.byteLength;
    if (size > MAX_LIST_BYTES) {
      return undefined;
    }
    chunks.push(chunk);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

/** The Status List in the claims of a verified token (section 4.2). */
export async function readStatusList(
  claims: JwtClaims,
): Promise<StatusList | undefined> {
  const list = claims["status_list"];
  const { bits, lst } = isRecord(list) ? list : {};
  if (
    (bits !== 1 && bits !== 2 && bits !== 4 && bits !== 8) ||
    typeof lst !== "string"
  ) {
    return undefined;
  }
  const compressed = base64UrlBytes(lst);
  const bytes =
    compressed === undefined ? undefined : await inflate(compressed);
  return bytes === undefined ? undefined : { bits, bytes };
}

/** The status at `index`, or `undefined` outside the list. */
export function statusAt(
  { bits, bytes }: StatusList,
  index: number,
): number | undefined {
  const perByte = 8 / bits;
  const byte = bytes[Math.floor(index / perByte)];
  return byte === undefined
    ? undefined
    : Math.floor(byte / 2 ** ((index % perByte) * bits)) % 2 ** bits;
}
