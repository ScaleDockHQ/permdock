import type { JsonWebKeyLike } from "../core/subject.ts";
import type { BareItem, Member, Parameters } from "./structured-fields.ts";

import { compact } from "../core/compact.ts";
import {
  parseDictionary,
  serializeMember,
  serializeParams,
  stringOf,
} from "./structured-fields.ts";

/** A covered component: its name, its parameters and its serialized identifier. */
export type Component = {
  readonly name: string;
  readonly params: Parameters;
  readonly identifier: string;
};

/** One labelled member of `Signature-Input` (RFC 9421 section 4.1). */
export type MessageSignature = {
  readonly label: string;
  readonly components: readonly Component[];
  readonly created?: number;
  readonly expires?: number;
  readonly keyid?: string;
  readonly alg?: string;
  readonly tag?: string;
  /** Every signature parameter, with the ones a profile adds. */
  readonly parameters: Parameters;
  /** The serialized inner list, the value of `@signature-params`. */
  readonly signatureParams: string;
};

/**
 * Request fields known to be Dictionaries: `;sf` needs the field's type, and a
 * field that is not listed cannot be covered with it.
 */
const DICTIONARY_FIELDS: ReadonlySet<string> = new Set([
  "accept-signature",
  "content-digest",
  "priority",
  "repr-digest",
  "signature",
  "signature-agent",
  "signature-input",
  "want-content-digest",
  "want-repr-digest",
]);

function integerOf(item: BareItem | undefined): number | undefined {
  return typeof item?.value === "number" ? item.value : undefined;
}

function toSignature(
  label: string,
  member: Member,
): MessageSignature | undefined {
  if (!("items" in member)) {
    return undefined;
  }
  const components = member.items.flatMap((item): readonly Component[] => {
    const name = stringOf(item.bare);
    return name === undefined
      ? []
      : [{ name, params: item.params, identifier: serializeMember(item) }];
  });
  if (components.length !== member.items.length) {
    return undefined;
  }
  const { params } = member;
  return compact<MessageSignature>({
    label,
    components,
    created: integerOf(params.get("created")),
    expires: integerOf(params.get("expires")),
    keyid: stringOf(params.get("keyid")),
    alg: stringOf(params.get("alg")),
    tag: stringOf(params.get("tag")),
    parameters: params,
    signatureParams: serializeMember(member),
  });
}

/**
 * Every signature `Signature-Input` declares, or `undefined` when it is
 * malformed.
 */
export function parseSignatureInput(
  field: string,
): readonly MessageSignature[] | undefined {
  const members = [...(parseDictionary(field) ?? [])];
  const signatures = members.flatMap(
    ([label, member]) => toSignature(label, member) ?? [],
  );
  return signatures.length > 0 && signatures.length === members.length
    ? signatures
    : undefined;
}

/** The signature bytes under `label` in the `Signature` field. */
export function signatureBytes(
  field: string,
  label: string,
): Uint8Array | undefined {
  const member = parseDictionary(field)?.get(label);
  return member !== undefined &&
    "bare" in member &&
    member.bare.value instanceof Uint8Array
    ? member.bare.value
    : undefined;
}

/**
 * The signature base (RFC 9421 section 2.5), or `undefined` when the request
 * cannot produce a covered component.
 */
export function signatureBase(
  request: Request,
  signature: MessageSignature,
): Uint8Array | undefined {
  const lines: string[] = [];
  const seen = new Set<string>();
  for (const component of signature.components) {
    const value = componentValue(request, component);
    if (value === undefined || seen.has(component.identifier)) {
      return undefined;
    }
    seen.add(component.identifier);
    lines.push(`${component.identifier}: ${value}`);
  }
  lines.push(`"@signature-params": ${signature.signatureParams}`);
  return new TextEncoder().encode(lines.join("\n"));
}

function componentValue(
  request: Request,
  component: Component,
): string | undefined {
  if (component.name === "@query-param") {
    return queryParamValue(request, component.params);
  }
  if (component.name.startsWith("@")) {
    return component.params.size === 0
      ? derivedValue(request, component.name)
      : undefined;
  }
  return fieldValue(request, component);
}

/** RFC 9421 section 2.2. `URL` lower-cases the host and drops a default port. */
function derivedValue(request: Request, name: string): string | undefined {
  const url = new URL(request.url);
  switch (name) {
    case "@method":
      return request.method;
    case "@authority":
      return url.host;
    case "@path":
      return url.pathname;
    case "@query":
      return url.search === "" ? "?" : url.search;
    case "@target-uri":
      url.hash = "";
      return url.href;
    case "@scheme":
      return url.protocol.replace(":", "");
    case "@request-target":
      return `${url.pathname}${url.search}`;
    default:
      return undefined;
  }
}

/** The form-urlencoded percent-encode set of the URL standard. */
function formEncode(value: string): string {
  return encodeURIComponent(value).replaceAll(
    /[!'()~]/gu,
    (char) => `%${(char.codePointAt(0) ?? 0).toString(16).toUpperCase()}`,
  );
}

/**
 * RFC 9421 section 2.2.8: a parameter that occurs more than once cannot be
 * covered.
 */
function queryParamValue(
  request: Request,
  params: Parameters,
): string | undefined {
  const name = stringOf(params.get("name"));
  if (name === undefined || params.size !== 1) {
    return undefined;
  }
  const matches = [...new URL(request.url).searchParams].filter(
    ([key]) => formEncode(key) === name,
  );
  const value = matches[0]?.[1];
  return matches.length === 1 && value !== undefined
    ? formEncode(value)
    : undefined;
}

/**
 * RFC 9421 section 2.1. `;req` and `;tr` need a response or trailers, so they
 * cannot be covered. `Request` joins repeated field lines, so `;bs` verifies
 * for a field sent on one line.
 */
function fieldValue(
  request: Request,
  { name, params }: Component,
): string | undefined {
  const raw = request.headers.get(name);
  if (raw === null || name !== name.toLowerCase()) {
    return undefined;
  }
  if (params.size === 0) {
    return raw.trim();
  }
  const key = stringOf(params.get("key"));
  const strict = params.get("sf")?.value === true;
  if (params.size === 1 && params.get("bs")?.value === true) {
    return `:${btoa(raw.trim())}:`;
  }
  if (key !== undefined && params.size === (strict ? 2 : 1)) {
    const member = parseDictionary(raw)?.get(key);
    return member === undefined ? undefined : serializeMember(member);
  }
  return strict && params.size === 1 && DICTIONARY_FIELDS.has(name)
    ? serializeDictionary(raw)
    : undefined;
}

function serializeDictionary(raw: string): string | undefined {
  const members = parseDictionary(raw);
  return members === undefined
    ? undefined
    : [...members]
        .map(([key, member]) =>
          "bare" in member && member.bare.value === true
            ? `${key}${serializeParams(member.params)}`
            : `${key}=${serializeMember(member)}`,
        )
        .join(", ");
}

export type ByteSigner = (data: Uint8Array) => Promise<Uint8Array>;

type Algorithm = {
  readonly importParams:
    | string
    | { readonly name: string; readonly namedCurve: string };
  readonly verifyParams:
    | string
    | { readonly name: string; readonly hash: string };
};

const ALGORITHMS: ReadonlyMap<string, Algorithm> = new Map([
  ["ed25519", { importParams: "Ed25519", verifyParams: "Ed25519" }],
  [
    "ecdsa-p256-sha256",
    {
      importParams: { name: "ECDSA", namedCurve: "P-256" },
      verifyParams: { name: "ECDSA", hash: "SHA-256" },
    },
  ],
]);

export function algorithmFromJwk(
  key: JsonWebKeyLike & { readonly crv?: string },
): string | undefined {
  if (key.kty === "OKP" && key.crv === "Ed25519") {
    return "ed25519";
  }
  return key.kty === "EC" && key.crv === "P-256"
    ? "ecdsa-p256-sha256"
    : undefined;
}

export async function verifyBytes(
  key: JsonWebKeyLike,
  alg: string,
  signature: Uint8Array,
  data: Uint8Array,
): Promise<boolean> {
  const algorithm = ALGORITHMS.get(alg);
  if (algorithm === undefined) {
    return false;
  }
  try {
    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      // SAFETY: key is a JWK from the key lookup; importKey rejects a bad one and the catch denies.
      key as never,
      algorithm.importParams,
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      algorithm.verifyParams,
      cryptoKey,
      // SAFETY: signatureBytes and TextEncoder build both arrays over plain ArrayBuffers.
      signature as Uint8Array<ArrayBuffer>,
      // SAFETY: as above.
      data as Uint8Array<ArrayBuffer>,
    );
  } catch {
    return false;
  }
}

/** An Ed25519 or P-256 private JWK ready to sign, with its algorithm name. */
export async function importSigningKey(
  key: JsonWebKeyLike & { readonly crv?: string },
): Promise<{ readonly alg: string; readonly sign: ByteSigner }> {
  const alg = algorithmFromJwk(key);
  const algorithm = alg === undefined ? undefined : ALGORITHMS.get(alg);
  if (alg === undefined || algorithm === undefined) {
    throw new TypeError("PermDock: a signing key must be Ed25519 or P-256");
  }
  const cryptoKey = await crypto.subtle.importKey(
    "jwk",
    // SAFETY: key is the app's own private JWK; importKey rejects a bad one.
    key as never,
    algorithm.importParams,
    false,
    ["sign"],
  );
  return {
    alg,
    sign: async (data) =>
      new Uint8Array(
        await crypto.subtle.sign(
          algorithm.verifyParams,
          cryptoKey,
          // SAFETY: TextEncoder builds the array over a plain ArrayBuffer.
          data as Uint8Array<ArrayBuffer>,
        ),
      ),
  };
}
