import { isReadonlyArray, isRecord } from "../core/compact.ts";
export type DecodedHeader = {
  readonly alg?: string;
  readonly kid?: string;
  readonly typ?: string;
  readonly cty?: string;
  readonly enc?: string;
  readonly zip?: string;
  readonly crit?: readonly string[];
  readonly [key: string]: unknown;
};

function compactParts(token: string): readonly string[] {
  return token.split(".");
}

export function isJwe(token: string): boolean {
  return compactParts(token).length === 5;
}

export function decodeHeader(token: string): DecodedHeader | undefined {
  // SAFETY: unverified header, checked to be an object; fields are compared by value, jose re-checks.
  return decodePart(token, 0) as DecodedHeader | undefined;
}

/** The claims of a token nobody verified yet. Never decide anything on them. */
export function decodeClaims(
  token: string,
): Readonly<Record<string, unknown>> | undefined {
  return decodePart(token, 1);
}

function decodePart(
  token: string,
  index: 0 | 1,
): Record<string, unknown> | undefined {
  const encoded = compactParts(token)[index];
  if (encoded === undefined || encoded.length === 0) {
    return undefined;
  }
  try {
    const padded = encoded.replaceAll("-", "+").replaceAll("_", "/");
    const pad =
      padded.length % 4 === 0 ? "" : "=".repeat(4 - (padded.length % 4));
    const bytes = Uint8Array.from(
      atob(`${padded}${pad}`),
      (character) => character.codePointAt(0) ?? 0,
    );
    const value: unknown = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    );
    return isRecord(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

export function unknownCrit(header: DecodedHeader): boolean {
  const crit = header.crit;
  if (crit === undefined) {
    return false;
  }
  if (!isReadonlyArray(crit)) {
    return true;
  }
  const understood = new Set(["alg", "kid", "typ", "cty", "enc"]);
  return crit.some((name) => typeof name !== "string" || !understood.has(name));
}

export function normalizeTyp(typ: string | undefined): string | undefined {
  if (typ === undefined) {
    return undefined;
  }
  const lower = typ.toLowerCase();
  return lower.startsWith("application/")
    ? lower.slice("application/".length)
    : lower;
}
