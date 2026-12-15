import type { JsonWebKeyLike } from "../core/subject.ts";

import { canonicalJson } from "../core/canonical-json.ts";
import { isRecord } from "../core/compact.ts";
import { bytesToBase64Url, sha256 } from "../core/sha256.ts";
import { decodeBase64, encodeBase64 } from "./base64.ts";
import { importSigningKey, verifyBytes } from "./message-signature.ts";

const ECDSA = "ecdsa-p256-sha256";
const PROFILE = "record_integrity";

/** An OCSF event as `toOcsf` and `accessToOcsf` return it. */
export type OcsfEvent = {
  readonly type_uid: number;
  readonly metadata: {
    readonly uid?: string;
    readonly profiles?: readonly string[];
  };
};

/**
 * An OCSF `fingerprint`: the SHA-256 of the event's RFC 8785 form, in
 * base64url.
 */
export type OcsfFingerprint = {
  readonly algorithm_id: 3;
  readonly algorithm: "SHA-256";
  readonly encoding_id: 3;
  readonly encoding: "Base64URL";
  readonly serialization_id: 2;
  readonly serialization: "JCS";
  readonly value: string;
};

/**
 * Where a chain stands: the OCSF `prev_event` the next event will carry. Store
 * it, so a restarted process continues the chain.
 */
export type OcsfChainHead = {
  readonly uid: string;
  readonly type_uid: number;
  readonly fingerprint: OcsfFingerprint;
};

/** An OCSF 1.10 `attestation`, with one ECDSA P-256 signature. */
export type OcsfAttestation = {
  readonly authority_uid: string;
  readonly chain_uid: string;
  readonly prev_event?: OcsfChainHead;
  readonly fingerprint: OcsfFingerprint;
  readonly signatures: readonly [
    {
      readonly algorithm_id: 3;
      readonly algorithm: "ECDSA";
      readonly serialization_id: 2;
      readonly serialization: "JCS";
      /** The raw signature, `r` then `s`, in standard base64. */
      readonly value: string;
    },
  ];
};

export type AttestedOcsfEvent<E extends OcsfEvent = OcsfEvent> = Omit<
  E,
  "metadata"
> & {
  readonly metadata: Omit<E["metadata"], "uid" | "profiles"> & {
    readonly uid: string;
    readonly profiles: readonly string[];
  };
  readonly attestation_list: readonly [OcsfAttestation];
};

export type OcsfAttestorOptions = {
  /**
   * A private P-256 JWK. ECDSA with SHA-256 signs the event's fingerprint
   * itself, so a verifier needs no other rule. Keep the key out of the log's
   * reach.
   */
  readonly key: JsonWebKeyLike & { readonly crv?: string };
  /** `authority_uid`: who attests, such as the URL that serves the JWKS. */
  readonly authority: string;
  /**
   * `chain_uid`. One writer owns a chain: give each instance that writes at the
   * same time its own.
   */
  readonly chain: string;
  /** The head a previous process stored; without it the chain starts here. */
  readonly previous?: OcsfChainHead;
};

export type OcsfAttestor = {
  /**
   * Adds the `record_integrity` profile and an attestation linked to the event
   * before it. Calls are chained in the order they are made. Write each result,
   * in order: a missing one breaks the chain.
   */
  readonly attest: <E extends OcsfEvent>(
    event: E,
  ) => Promise<AttestedOcsfEvent<E>>;
  readonly head: () => OcsfChainHead | undefined;
};

/**
 * What an attestation covers, signed in RFC 8785 form: the event without the
 * attestation's own fingerprint and signatures.
 */
function attestedContent(event: object, covered: object): object {
  return { ...event, attestation_list: [covered] };
}

/** RFC 8785 text, or `undefined` for a value nested too deeply to write. */
function canonicalOf(value: unknown): string | undefined {
  try {
    return canonicalJson(value);
  } catch {
    return undefined;
  }
}

function fingerprintOf(text: string): OcsfFingerprint {
  return Object.freeze({
    algorithm_id: 3,
    algorithm: "SHA-256",
    encoding_id: 3,
    encoding: "Base64URL",
    serialization_id: 2,
    serialization: "JCS",
    value: bytesToBase64Url(sha256(text)),
  });
}

/**
 * Signs OCSF events and links them in a tamper-evident chain, with the
 * `record_integrity` profile of OCSF 1.10.
 */
export function ocsfAttestor(options: OcsfAttestorOptions): OcsfAttestor {
  const { authority, chain } = options;
  if (authority.length === 0 || chain.length === 0) {
    throw new TypeError(
      "PermDock: ocsfAttestor needs an authority and a chain",
    );
  }
  if (options.key.kty !== "EC" || options.key.crv !== "P-256") {
    throw new TypeError("PermDock: ocsfAttestor needs a private P-256 JWK");
  }
  const signing = importSigningKey(options.key);
  // A bad key is reported by the first `attest`, not as an unhandled rejection.
  signing.catch(() => undefined);
  let head = options.previous;
  let queue: Promise<unknown> = Promise.resolve();

  async function link<E extends OcsfEvent>(
    event: E,
  ): Promise<AttestedOcsfEvent<E>> {
    if ("attestation_list" in event) {
      throw new TypeError("PermDock: the event already has an attestation");
    }
    const { sign } = await signing;
    const uid = event.metadata.uid ?? crypto.randomUUID();
    const content = {
      ...event,
      metadata: {
        ...event.metadata,
        uid,
        profiles: [...(event.metadata.profiles ?? []), PROFILE],
      },
    };
    const covered = {
      authority_uid: authority,
      chain_uid: chain,
      ...(head === undefined ? {} : { prev_event: head }),
    };
    const text = canonicalJson(attestedContent(content, covered));
    const fingerprint = fingerprintOf(text);
    const value = encodeBase64(await sign(new TextEncoder().encode(text)));
    head = Object.freeze({ uid, type_uid: event.type_uid, fingerprint });
    // SAFETY: content is the event with the metadata members the type adds.
    return {
      ...content,
      attestation_list: [
        {
          ...covered,
          fingerprint,
          signatures: [
            {
              algorithm_id: 3,
              algorithm: "ECDSA",
              serialization_id: 2,
              serialization: "JCS",
              value,
            },
          ],
        },
      ],
    } as AttestedOcsfEvent<E>;
  }

  return Object.freeze({
    attest<E extends OcsfEvent>(event: E): Promise<AttestedOcsfEvent<E>> {
      const next = queue.then(() => link(event));
      queue = next.catch(() => undefined);
      return next;
    },
    head: () => head,
  });
}

export type VerifyOcsfChainOptions = {
  /** The authority's public keys. */
  readonly jwks: { readonly keys: readonly JsonWebKeyLike[] };
  readonly authority: string;
  readonly chain: string;
  /** The head before the first event, when `events` is not the whole chain. */
  readonly previous?: OcsfChainHead;
};

export type VerifyOcsfChainResult =
  | {
      readonly ok: true;
      /**
       * The last verified event. Compare it with a head kept elsewhere: events
       * cut from the end leave a chain that is still valid.
       */
      readonly head: OcsfChainHead;
    }
  | {
      readonly ok: false;
      /** The position of the first event that fails. */
      readonly index: number;
      readonly reason:
        | "empty"
        | "not-attested"
        | "wrong-chain"
        | "broken-link"
        | "altered"
        | "bad-signature";
    };

/**
 * Checks that `events`, in order, are one unbroken chain of `authority`. It
 * reads parsed JSON from storage and never throws for a bad event.
 */
export async function verifyOcsfChain(
  events: readonly unknown[],
  options: VerifyOcsfChainOptions,
): Promise<VerifyOcsfChainResult> {
  let head = options.previous;
  for (const [index, event] of events.entries()) {
    // oxlint-disable-next-line no-await-in-loop -- each event is checked against the one before it.
    const checked = await verifyLink(event, head, options);
    if (typeof checked === "string") {
      return { ok: false, index, reason: checked };
    }
    head = checked;
  }
  return events.length === 0 || head === undefined
    ? { ok: false, index: 0, reason: "empty" }
    : { ok: true, head };
}

async function verifyLink(
  event: unknown,
  previous: OcsfChainHead | undefined,
  options: VerifyOcsfChainOptions,
): Promise<
  | OcsfChainHead
  | Exclude<
      Extract<VerifyOcsfChainResult, { readonly ok: false }>["reason"],
      "empty"
    >
> {
  const metadata = isRecord(event) ? event["metadata"] : undefined;
  const list = isRecord(event) ? event["attestation_list"] : undefined;
  const attestation: unknown = Array.isArray(list) ? list[0] : undefined;
  if (
    !isRecord(event) ||
    !isRecord(metadata) ||
    !Array.isArray(list) ||
    list.length !== 1 ||
    !isRecord(attestation) ||
    typeof metadata["uid"] !== "string" ||
    typeof event["type_uid"] !== "number"
  ) {
    return "not-attested";
  }
  const { fingerprint, signatures, ...covered } = attestation;
  if (
    covered["authority_uid"] !== options.authority ||
    covered["chain_uid"] !== options.chain
  ) {
    return "wrong-chain";
  }
  if (
    canonicalOf(covered["prev_event"] ?? null) !==
    canonicalJson(previous ?? null)
  ) {
    return "broken-link";
  }
  const text = canonicalOf(attestedContent(event, covered));
  if (text === undefined) {
    return "altered";
  }
  const expected = fingerprintOf(text);
  if (canonicalOf(fingerprint ?? null) !== canonicalJson(expected)) {
    return "altered";
  }
  const signature: unknown =
    Array.isArray(signatures) && signatures.length === 1
      ? signatures[0]
      : undefined;
  if (
    !isRecord(signature) ||
    signature["algorithm_id"] !== 3 ||
    signature["serialization_id"] !== 2 ||
    typeof signature["value"] !== "string"
  ) {
    return "bad-signature";
  }
  const bytes = new TextEncoder().encode(text);
  const raw = decodeBase64(signature["value"]);
  const verified =
    raw !== undefined &&
    (
      await Promise.all(
        options.jwks.keys.map((key) => verifyBytes(key, ECDSA, raw, bytes)),
      )
    ).includes(true);
  return verified
    ? {
        uid: metadata["uid"],
        type_uid: event["type_uid"],
        fingerprint: expected,
      }
    : "bad-signature";
}
