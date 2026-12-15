import { canonicalJson } from "../core/canonical-json.ts";
import { isReadonlyArray, isRecord } from "../core/compact.ts";
import { isForbiddenKey } from "../core/paths.ts";
import { bytesToBase64Url, sha256 } from "../core/sha256.ts";
import { base64UrlBytes } from "./status-list.ts";

type Json = Readonly<Record<string, unknown>>;

export type SdJwt = {
  readonly jwt: string;
  readonly disclosures: readonly string[];
  /** Everything the Key Binding JWT signs: the text up to the last `~`. */
  readonly presented: string;
  /** `undefined` when the holder sent no Key Binding JWT. */
  readonly keyBinding: string | undefined;
};

const MAX_DISCLOSURES = 1000;
const MAX_DEPTH = 32;

/** Claims an SD-JWT VC must not disclose selectively (section 2.2.2.3). */
const ALWAYS_VISIBLE = [
  "iss",
  "nbf",
  "exp",
  "cnf",
  "vct",
  "vct#integrity",
  "aka_vcts",
  "status",
];

/** The parts of a compact SD-JWT (RFC 9901 section 4). */
export function splitSdJwt(token: string): SdJwt | undefined {
  const parts = token.split("~");
  const jwt = parts[0] ?? "";
  const keyBinding = parts.at(-1) ?? "";
  const disclosures = parts.slice(1, -1);
  if (parts.length < 2 || jwt === "" || disclosures.length > MAX_DISCLOSURES) {
    return undefined;
  }
  return {
    jwt,
    disclosures,
    presented: token.slice(0, token.lastIndexOf("~") + 1),
    keyBinding: keyBinding === "" ? undefined : keyBinding,
  };
}

/** Base64url SHA-256 of an ASCII string: a disclosure digest or `sd_hash`. */
export const sdHash = (value: string): string =>
  bytesToBase64Url(sha256(value));

function refuse(message: string): never {
  throw new TypeError(`PermDock: invalid SD-JWT, ${message}`);
}

function parseDisclosure(encoded: string): readonly unknown[] {
  const bytes = base64UrlBytes(encoded);
  const value: unknown =
    bytes === undefined
      ? undefined
      : JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  return isReadonlyArray(value) && typeof value[0] === "string"
    ? value
    : refuse("a disclosure is malformed");
}

/**
 * The claims of a verified issuer-signed payload with each disclosed value in
 * its place (RFC 9901 section 7.1, steps 3 to 5). Throws for a digest that
 * repeats, a disclosure nothing refers to, a name that collides, and for a
 * claim SD-JWT VC does not allow to be disclosed selectively.
 */
export function discloseClaims(
  payload: Json,
  disclosures: readonly string[],
): Json {
  const algorithm = payload["_sd_alg"];
  if (algorithm !== undefined && algorithm !== "sha-256") {
    return refuse("its digests are not SHA-256");
  }
  const open = new Map(
    disclosures.map((encoded) => [sdHash(encoded), encoded] as const),
  );
  if (open.size !== disclosures.length) {
    return refuse("a disclosure repeats");
  }
  const seen = new Set<string>();

  /** The disclosure for a digest, or `undefined` for one that was withheld. */
  function take(
    digest: unknown,
    length: number,
  ): readonly unknown[] | undefined {
    if (typeof digest !== "string" || seen.has(digest)) {
      return refuse("a digest repeats or is malformed");
    }
    seen.add(digest);
    const encoded = open.get(digest);
    if (encoded === undefined) {
      return undefined;
    }
    open.delete(digest);
    const disclosure = parseDisclosure(encoded);
    return disclosure.length === length
      ? disclosure
      : refuse("a disclosure does not fit its place");
  }

  function list(values: readonly unknown[], depth: number): readonly unknown[] {
    return values.flatMap((item) => {
      if (!isRecord(item) || !Object.hasOwn(item, "...")) {
        return [visit(item, depth)];
      }
      if (Object.keys(item).length !== 1) {
        return refuse("an array digest has other members");
      }
      const disclosure = take(item["..."], 2);
      return disclosure === undefined ? [] : [visit(disclosure[1], depth)];
    });
  }

  function object(value: Json, depth: number): Json {
    const output: Record<string, unknown> = {};
    const set = (name: unknown, item: unknown): void => {
      if (
        typeof name !== "string" ||
        name === "_sd" ||
        name === "..." ||
        isForbiddenKey(name) ||
        Object.hasOwn(output, name)
      ) {
        refuse("a claim name is not allowed");
      } else {
        output[name] = visit(item, depth);
      }
    };
    for (const [name, item] of Object.entries(value)) {
      if (name !== "_sd") {
        set(name, item);
      }
    }
    if (Object.hasOwn(value, "_sd")) {
      const digests = value["_sd"];
      if (!isReadonlyArray(digests)) {
        return refuse("_sd is not an array");
      }
      for (const digest of digests) {
        const disclosure = take(digest, 3);
        if (disclosure !== undefined) {
          set(disclosure[1], disclosure[2]);
        }
      }
    }
    return output;
  }

  function visit(value: unknown, depth: number): unknown {
    if (depth > MAX_DEPTH) {
      return refuse("it is nested too deeply");
    }
    if (isReadonlyArray(value)) {
      return list(value, depth + 1);
    }
    return isRecord(value) ? object(value, depth + 1) : value;
  }

  const { _sd_alg: _algorithm, ...claims } = object(payload, 0);
  if (open.size > 0) {
    return refuse("a disclosure belongs to no digest");
  }
  const visible = (from: Json): string =>
    canonicalJson(ALWAYS_VISIBLE.map((name) => [from[name] ?? null]));
  return visible(claims) === visible(payload)
    ? claims
    : refuse("a claim that is always visible was disclosed");
}
