import type { AuthEvent } from "../core/event-types.ts";
import type { JwtClaims, TokenFailureCause } from "../core/interfaces.ts";
import type { JsonWebKeyLike, Subject } from "../core/subject.ts";
import type { MessageSignature } from "../server/message-signature.ts";
import type { ReplayStore } from "../ssf/types.ts";
import type { WorkloadPrincipal, WorkloadTrust } from "./workload-trust.ts";

import { DEFAULT_CLOCK_TOLERANCE_SECONDS } from "../core/clock-tolerance.ts";
import { compact, isRecord } from "../core/compact.ts";
import { freezeDeep } from "../core/freeze.ts";
import { bytesToBase64Url, sha256 } from "../core/sha256.ts";
import { anonymousSubject } from "../core/subject.ts";
import { nowSeconds } from "../core/time.ts";
import { contentDigestMatches } from "../server/content-digest.ts";
import {
  algorithmFromJwk,
  parseSignatureInput,
  signatureBase,
  signatureBytes,
  verifyBytes,
} from "../server/message-signature.ts";
import { stringOf } from "../server/structured-fields.ts";
import { claimOnce } from "../ssf/replay.ts";
import { decodeHeader, unknownCrit } from "./header.ts";
import { PRIVATE_MEMBERS, PROOF_ALGORITHMS } from "./jwk.ts";
import { loadJose } from "./load-jose.ts";

const WIT_HEADER = "workload-identity-token";
const TXN_HEADER = "txn-token";
const SIGNATURE_TAG = "wimse-workload-to-workload";
const DEFAULT_MAX_PROOF_AGE = 300;
const COMPACT_JWS = /^[\w-]+\.[\w-]+\.[\w-]+$/u;

export type WimseSubjectOptions = {
  readonly trust: WorkloadTrust;
  /**
   * Audience values this service accepts, compared as plain strings. Set this,
   * `origin` or both; never build either from the `Host` of the request.
   */
  readonly audience?: string | readonly string[];
  /**
   * The public origins of this service (`https://api.example.com`). A proof
   * whose audience is one of them followed by the path of the request is
   * accepted, which is what a sender uses by default.
   */
  readonly origin?: string | readonly string[];
  /**
   * Header fields with a token your app reads to decide, beside `Txn-Token`.
   * Each one the request has must be covered by the proof.
   */
  readonly contextHeaders?: readonly string[];
  /** Refuses a proof this workload already used. */
  readonly replay?: ReplayStore;
  /** Seconds a proof may still be valid for; default 300. */
  readonly maxProofAge?: number;
  /**
   * Set when your app signs its responses. Without it a request that asks for a
   * signed response is refused.
   */
  readonly signsResponses?: boolean;
  readonly clockTolerance?: number;
  readonly onAuth?: (event: AuthEvent) => void;
  readonly requestId?: string;
};

type ProofKey = JsonWebKeyLike & { readonly alg: string };

type Proof = {
  readonly request: Request;
  readonly wit: string;
  readonly key: ProofKey;
  readonly workload: string;
  readonly audiences: ReadonlySet<string>;
  readonly context: readonly string[];
  readonly tolerance: number;
  readonly options: WimseSubjectOptions;
};

function listOf(
  value: string | readonly string[] | undefined,
): readonly string[] {
  return value === undefined ? [] : typeof value === "string" ? [value] : value;
}

function hashOf(value: string): string {
  return bytesToBase64Url(sha256(value));
}

/** `cnf.jwk` of the WIT: a public key with the `alg` the proof must use. */
function proofKey(claims: JwtClaims): ProofKey | undefined {
  const cnf = claims["cnf"];
  const jwk = isRecord(cnf) ? cnf["jwk"] : undefined;
  return isRecord(jwk) &&
    typeof jwk["kty"] === "string" &&
    typeof jwk["alg"] === "string" &&
    PROOF_ALGORITHMS.has(jwk["alg"]) &&
    !PRIVATE_MEMBERS.some((member) => member in jwk)
    ? { ...jwk, kty: jwk["kty"], alg: jwk["alg"] }
    : undefined;
}

function lifetimeOk(expires: unknown, proof: Proof): expires is number {
  const now = nowSeconds();
  return (
    typeof expires === "number" &&
    expires + proof.tolerance > now &&
    expires - now <=
      (proof.options.maxProofAge ?? DEFAULT_MAX_PROOF_AGE) + proof.tolerance
  );
}

/** Whether the proof was never used before, when the app keeps a replay store. */
function firstUse(
  proof: Proof,
  kind: string,
  id: string,
  expires: number,
): Promise<boolean> {
  return proof.options.replay === undefined
    ? Promise.resolve(true)
    : claimOnce(
        proof.options.replay,
        `${kind}\u0000${proof.workload}\u0000${id}`,
        expires + proof.tolerance,
      );
}

/** The `tth` and `oth` claims name every context token of the request. */
function coversContext(claims: JwtClaims, proof: Proof): boolean {
  const { headers } = proof.request;
  const txn = headers.get(TXN_HEADER);
  if ((claims["tth"] ?? null) !== (txn === null ? null : hashOf(txn.trim()))) {
    return false;
  }
  const others = claims["oth"] ?? {};
  return (
    isRecord(others) &&
    Object.entries(others).every(([name, hash]) => {
      const value = /^[a-z0-9!#$%&'*+.^_`|~-]+$/u.test(name)
        ? headers.get(name)
        : null;
      return value !== null && hash === hashOf(value.trim());
    }) &&
    proof.context.every(
      (name) =>
        name === TXN_HEADER ||
        !headers.has(name) ||
        Object.hasOwn(others, name),
    )
  );
}

/** Section 2 of draft-ietf-wimse-wpt-02. */
async function proofTokenOk(token: string, proof: Proof): Promise<boolean> {
  const header = decodeHeader(token);
  if (
    !COMPACT_JWS.test(token) ||
    header === undefined ||
    unknownCrit(header) ||
    header.alg !== proof.key.alg
  ) {
    return false;
  }
  const jose = await loadJose();
  // SAFETY: proofKey checked the members it reads; importJWK rejects a malformed key.
  const key = await jose.importJWK(proof.key as never, proof.key.alg);
  const { payload } = await jose.jwtVerify(token, key, {
    typ: "wpt+jwt",
    algorithms: [proof.key.alg],
    audience: [...proof.audiences],
    requiredClaims: ["aud", "exp", "jti", "wth"],
    clockTolerance: proof.tolerance,
  });
  const { jti, exp } = payload;
  return (
    typeof jti === "string" &&
    jti !== "" &&
    lifetimeOk(exp, proof) &&
    payload["wth"] === hashOf(proof.wit) &&
    coversContext(payload, proof) &&
    (await firstUse(proof, "wpt", jti, exp))
  );
}

/** The components section 3 asks for, given what the request carries. */
function requiredComponents(proof: Proof): readonly string[] {
  const present = [
    "content-type",
    "content-digest",
    "authorization",
    ...proof.context,
  ].filter((name) => proof.request.headers.has(name));
  return [
    "@method",
    "@path",
    "@query",
    WIT_HEADER,
    ...(proof.request.body === null ? [] : ["content-digest"]),
    ...present,
  ];
}

/** Section 3 of draft-ietf-wimse-http-signature-09. */
async function signatureOk(
  signature: MessageSignature,
  proof: Proof,
): Promise<boolean> {
  const { parameters, created, expires, components } = signature;
  const covered = new Set(
    components
      .filter(({ params }) => params.size === 0)
      .map(({ name }) => name),
  );
  const nonce = stringOf(parameters.get("nonce"));
  const audience = stringOf(parameters.get("wimse-aud"));
  const now = nowSeconds();
  if (
    signature.keyid !== undefined ||
    signature.alg !== undefined ||
    parameters.has("keyid") ||
    parameters.has("alg") ||
    nonce === undefined ||
    nonce === "" ||
    audience === undefined ||
    !proof.audiences.has(audience) ||
    created === undefined ||
    created > now + proof.tolerance ||
    !lifetimeOk(expires, proof) ||
    (parameters.get("wimse-sign-response")?.value === true &&
      proof.options.signsResponses !== true) ||
    !requiredComponents(proof).every((name) => covered.has(name))
  ) {
    return false;
  }
  const algorithm = algorithmFromJwk(proof.key);
  const bytes = signatureBytes(
    proof.request.headers.get("Signature") ?? "",
    signature.label,
  );
  const base = signatureBase(proof.request, signature);
  return (
    algorithm !== undefined &&
    bytes !== undefined &&
    base !== undefined &&
    (await verifyBytes(proof.key, algorithm, bytes, base)) &&
    (!covered.has("content-digest") ||
      (await contentDigestMatches(proof.request))) &&
    (await firstUse(proof, "wimse-signature", nonce, expires))
  );
}

/**
 * Every proof the request carries must hold, and it must carry one: a `WPT`
 * credential, a WIMSE signature, or both.
 */
async function possessionProven(proof: Proof): Promise<boolean> {
  const { headers } = proof.request;
  const wpt = /^wpt +(\S+)$/iu.exec(headers.get("Authorization") ?? "")?.[1];
  const input = headers.get("Signature-Input");
  const signatures =
    input === null
      ? []
      : (parseSignatureInput(input) ?? []).filter(
          ({ tag }) => tag === SIGNATURE_TAG,
        );
  const [signature, second] = signatures;
  if (
    second !== undefined ||
    (wpt === undefined && signature === undefined) ||
    (wpt === undefined && /^wpt\b/iu.test(headers.get("Authorization") ?? ""))
  ) {
    return false;
  }
  return (
    (wpt === undefined || (await proofTokenOk(wpt, proof))) &&
    (signature === undefined || (await signatureOk(signature, proof)))
  );
}

/**
 * Resolves the Workload Identity Token of a request into a `workload`
 * principal, once the request proves it holds the token's key: with a Workload
 * Proof Token (draft-ietf-wimse-wpt-02) or an HTTP message signature
 * (draft-ietf-wimse-http-signature-09). Every failure is the anonymous subject,
 * never a throw, and a token without a proof is a failure.
 */
export async function subjectFromWimse(
  request: Request,
  options: WimseSubjectOptions,
): Promise<Subject<WorkloadPrincipal> | Subject> {
  const wit = request.headers.get(WIT_HEADER)?.trim() ?? "";
  if (wit === "") {
    return anonymousSubject();
  }
  const header = decodeHeader(wit);
  const deny = (cause: TokenFailureCause): Subject => {
    options.onAuth?.(
      compact<AuthEvent>({
        reason: "invalid-token",
        cause,
        source: "wimse",
        kid: header?.kid,
        alg: header?.alg,
        typ: header?.typ,
        requestId: options.requestId,
      }),
    );
    return anonymousSubject();
  };
  try {
    const { pathname } = new URL(request.url);
    const audiences = new Set([
      ...listOf(options.audience),
      ...listOf(options.origin).map(
        (origin) => `${new URL(origin).origin}${pathname}`,
      ),
    ]);
    if (audiences.size === 0) {
      return deny("wrong-audience");
    }
    if (!COMPACT_JWS.test(wit)) {
      return deny("malformed");
    }
    const tolerance = options.clockTolerance ?? DEFAULT_CLOCK_TOLERANCE_SECONDS;
    const verified = await options.trust.verify(wit, "wit", {
      typ: ["wit+jwt"],
      clockTolerance: tolerance,
    });
    if (!verified.ok) {
      return deny(verified.cause);
    }
    const key = proofKey(verified.claims);
    if (key === undefined) {
      return deny("invalid-claims");
    }
    const proven = await possessionProven({
      request,
      wit,
      key,
      workload: verified.principal.id,
      audiences,
      context: [
        TXN_HEADER,
        ...(options.contextHeaders ?? []).map((name) => name.toLowerCase()),
      ],
      tolerance,
      options,
    });
    return proven
      ? freezeDeep({ principal: verified.principal, context: {} })
      : deny("workload-proof-invalid");
  } catch {
    return deny("workload-proof-invalid");
  }
}
