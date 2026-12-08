/**
 * The definition in a link: deflate-raw, then base64url, in the `d` search
 * parameter. Both directions are bounded, so a crafted link cannot make the
 * page inflate a large text.
 */

import { DEFINITION_LIMITS } from "./json";

/** The longest `d` value the playground writes or reads, in characters. */
export const SHARE_PARAM_LIMIT = 8000;

/** The most bytes a link may inflate to: the definition limit in UTF-8. */
const INFLATED_LIMIT = DEFINITION_LIMITS.maxLength * 3;

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCodePoint(byte);
  }
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/[=]+$/u, "");
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> | undefined {
  if (!/^[A-Za-z0-9_-]*$/u.test(text)) {
    return undefined;
  }
  const padded = text.replaceAll("-", "+").replaceAll("_", "/");
  try {
    const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
    return Uint8Array.from(binary, (char) => char.codePointAt(0) ?? 0);
  } catch {
    return undefined;
  }
}

async function readAll(
  stream: ReadableStream<Uint8Array>,
  limit: number,
): Promise<Uint8Array | undefined> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      return undefined;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export type Encoded =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly reason: "too-large" };

/** The `d` value for `text`, or `too-large` past the link limit. */
export async function encodeDefinition(text: string): Promise<Encoded> {
  const input = new Blob([new TextEncoder().encode(text)]).stream();
  const bytes = await readAll(
    input.pipeThrough(new CompressionStream("deflate-raw")),
    SHARE_PARAM_LIMIT,
  );
  if (bytes === undefined) {
    return { ok: false, reason: "too-large" };
  }
  const value = toBase64Url(bytes);
  return value.length > SHARE_PARAM_LIMIT
    ? { ok: false, reason: "too-large" }
    : { ok: true, value };
}

/**
 * The text a `d` value holds, or `undefined` for a value that is too long, not
 * base64url, not deflate-raw, inflates past the limit or is not UTF-8.
 */
export async function decodeDefinition(
  value: string,
): Promise<string | undefined> {
  if (value.length === 0 || value.length > SHARE_PARAM_LIMIT) {
    return undefined;
  }
  const bytes = fromBase64Url(value);
  if (bytes === undefined) {
    return undefined;
  }
  try {
    const inflated = await readAll(
      new Blob([bytes])
        .stream()
        .pipeThrough(new DecompressionStream("deflate-raw")),
      INFLATED_LIMIT,
    );
    return inflated === undefined
      ? undefined
      : new TextDecoder("utf-8", { fatal: true }).decode(inflated);
  } catch {
    return undefined;
  }
}
