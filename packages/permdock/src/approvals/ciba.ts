import type { JwtClaims, TokenVerifier } from "../core/interfaces.ts";
import type { Subject } from "../core/subject.ts";
import type { Instant } from "../core/time.ts";
import type { IdTokenClaims, VerifyIdTokenResult } from "../jwt/id-token.ts";
import type { ReplayStore } from "../ssf/types.ts";
import type { ActingApproverOptions } from "./acting.ts";
import type { ApprovalRequest, ApprovalStore } from "./types.ts";

import { DEFAULT_CLOCK_TOLERANCE_SECONDS } from "../core/clock-tolerance.ts";
import { compact } from "../core/compact.ts";
import { bytesToBase64Url, sha256Digest } from "../core/sha256.ts";
import { dateAt } from "../core/time.ts";
import { checkIdToken } from "../jwt/id-token-check.ts";
import { claimOnce } from "../ssf/replay.ts";
import { actingApprover, actingVerdict } from "./acting.ts";
import { ApprovalError } from "./errors.ts";

const AUTH_REQ_ID_CLAIM = "urn:openid:params:jwt:claim:auth_req_id";
const RT_HASH_CLAIM = "urn:openid:params:jwt:claim:rt_hash";

/**
 * Providers cap `binding_message`, and CIBA Core section 7.1 asks for a short
 * one in plain text.
 */
const MAX_BINDING_MESSAGE = 64;

export type CibaAuthenticationRequestOptions = {
  /**
   * What both devices show; by default the permission and the resource id.
   * Write it from the stored request, never from model output.
   */
  readonly bindingMessage?: string;
  /** Scopes beside `openid`. */
  readonly scopes?: readonly string[];
  readonly acrValues?: readonly string[];
  readonly now?: Instant;
};

/**
 * The parameters of a CIBA authentication request that come from the approval.
 * The caller adds exactly one hint and its client authentication.
 */
export type CibaAuthenticationRequest = {
  readonly scope: string;
  readonly binding_message: string;
  /** Seconds, so the prompt does not outlive the approval request. */
  readonly requested_expiry: number;
  readonly acr_values?: string;
};

/** What the OpenID Provider delivered: a token response or a push callback. */
export type CibaTokens = {
  readonly id_token?: string;
  readonly access_token?: string;
  readonly refresh_token?: string;
  /** In a push callback. */
  readonly auth_req_id?: string;
};

export type CibaConfirmation = {
  /** The token of the approval request the prompt was sent for. */
  readonly token: string;
  /**
   * The `auth_req_id` the provider acknowledged for that approval, as the
   * backend stored it; never one read from the callback.
   */
  readonly authReqId: string;
  readonly tokens: CibaTokens;
  readonly note?: string;
};

export type CibaApprovalOptions = ActingApproverOptions & {
  /** Verifies the ID token, such as `joseTokenVerifier({ discovery })`. */
  readonly verifier: TokenVerifier;
  readonly issuer: string;
  readonly clientId: string;
  /**
   * The client's registered delivery mode. `push` requires the ID token to bind
   * `auth_req_id` and the delivered tokens (CIBA Core section 10.3.1).
   */
  readonly delivery: "poll" | "ping" | "push";
  /**
   * The approver behind the verified ID token, with the roles and memberships
   * the app holds for `claims.sub`. `null` refuses.
   */
  readonly subject: (
    claims: IdTokenClaims,
  ) => Subject | null | undefined | Promise<Subject | null | undefined>;
  /** Accepted `acr` values; another or a missing one refuses. */
  readonly acr?: readonly string[];
  readonly requireDistinctApprover?: boolean;
  /**
   * Makes each ID token approve one request. Set it in `poll` and `ping` mode:
   * there the token need not name its `auth_req_id`, so nothing else tells it
   * from the token of another prompt. Share the store between processes.
   */
  readonly replay?: ReplayStore;
  readonly clockTolerance?: number;
};

/** The default message, in printable ASCII. */
function defaultBindingMessage(request: ApprovalRequest): string {
  const { id } = request.resource;
  return `Approve ${request.permission}${id === undefined ? "" : ` ${id}`}`
    .replaceAll(/[^ -~]/gu, "")
    .slice(0, MAX_BINDING_MESSAGE);
}

/**
 * The CIBA Core 1.0 request parameters that ask someone to confirm `request` on
 * their own device. PermDock does not send it: the provider's client does.
 * Throws `approval-not-pending` or `approval-expired` for a request nobody can
 * approve any more.
 */
export function cibaAuthenticationRequest(
  request: ApprovalRequest,
  options: CibaAuthenticationRequestOptions = {},
): CibaAuthenticationRequest {
  if (request.status !== "pending") {
    throw new ApprovalError("approval-not-pending", "approval is not pending");
  }
  const remaining = Math.floor(
    (Date.parse(request.expiresAt) - dateAt(options.now).getTime()) / 1000,
  );
  if (!(remaining > 0)) {
    throw new ApprovalError("approval-expired", "approval has expired");
  }
  const scopes = new Set(["openid", ...(options.scopes ?? [])]);
  return compact<CibaAuthenticationRequest>({
    scope: [...scopes].join(" "),
    binding_message: options.bindingMessage ?? defaultBindingMessage(request),
    requested_expiry: remaining,
    acr_values:
      options.acrValues === undefined || options.acrValues.length === 0
        ? undefined
        : options.acrValues.join(" "),
  });
}

function refuse(detail: string): ApprovalError {
  return new ApprovalError("approver-unauthenticated", detail);
}

/**
 * The hash of an `at_hash` (OpenID Connect Core section 3.1.3.6): the one of
 * the ID token's `alg`, and SHA-512 for Ed25519.
 */
function hashOf(alg: string): "SHA-256" | "SHA-512" | undefined {
  if (/^(?:ES|PS|RS|HS)256$/u.test(alg)) {
    return "SHA-256";
  }
  return alg === "Ed25519" || alg === "EdDSA" ? "SHA-512" : undefined;
}

async function bindsToken(
  claim: unknown,
  token: string,
  alg: string,
): Promise<boolean> {
  const hash = hashOf(alg);
  if (hash === undefined || typeof claim !== "string") {
    return false;
  }
  const digest = new Uint8Array(
    await crypto.subtle.digest(hash, new TextEncoder().encode(token)),
  );
  return claim === bytesToBase64Url(digest.slice(0, digest.length / 2));
}

/** CIBA Core section 10.3.1: what a push-mode ID token must bind. */
async function pushViolation(
  confirmation: CibaConfirmation,
  { claims, header }: Extract<VerifyIdTokenResult, { readonly ok: true }>,
): Promise<string | undefined> {
  const { tokens } = confirmation;
  if (
    tokens.auth_req_id !== confirmation.authReqId ||
    claims[AUTH_REQ_ID_CLAIM] !== confirmation.authReqId
  ) {
    return "the ID token is not bound to this auth_req_id";
  }
  if (
    tokens.access_token === undefined ||
    !(await bindsToken(claims["at_hash"], tokens.access_token, header.alg))
  ) {
    return "the ID token does not bind the access token";
  }
  return tokens.refresh_token === undefined ||
    (await bindsToken(claims[RT_HASH_CLAIM], tokens.refresh_token, header.alg))
    ? undefined
    : "the ID token does not bind the refresh token";
}

/** A poll or ping response is bound by its own TLS exchange; a claim must agree. */
function pollViolation(
  { tokens, authReqId }: CibaConfirmation,
  claims: JwtClaims,
): string | undefined {
  const bound = [tokens.auth_req_id, claims[AUTH_REQ_ID_CLAIM]];
  return bound.every((value) => value === undefined || value === authReqId)
    ? undefined
    : "the ID token names another auth_req_id";
}

/**
 * Approves a request with the ID token of a CIBA Core 1.0 authentication. The
 * token proves who confirmed and when; whether that person may approve is
 * decided as in `approvalsHandler`. A token issued before the approval request
 * is refused, so an earlier sign-in never counts as a confirmation, and with
 * `replay` a token approves one request. Throws an `ApprovalError`.
 */
export async function resolveCibaApproval(
  store: ApprovalStore,
  confirmation: CibaConfirmation,
  options: CibaApprovalOptions,
): Promise<ApprovalRequest> {
  const request = await store.get(confirmation.token);
  if (request === null) {
    throw new ApprovalError("approval-not-found", "approval was not found");
  }
  const { id_token: idToken } = confirmation.tokens;
  if (
    typeof idToken !== "string" ||
    typeof confirmation.authReqId !== "string" ||
    confirmation.authReqId === ""
  ) {
    throw refuse("a CIBA confirmation needs an ID token and its auth_req_id");
  }
  const verified = await checkIdToken(
    idToken,
    compact({
      verifier: options.verifier,
      issuer: options.issuer,
      clientId: options.clientId,
      clockTolerance: options.clockTolerance,
    }),
  );
  if (!verified.ok) {
    throw refuse(`the CIBA ID token was rejected: ${verified.cause}`);
  }
  const { claims } = verified;
  const violation =
    options.delivery === "push"
      ? await pushViolation(confirmation, verified)
      : pollViolation(confirmation, claims);
  if (violation !== undefined) {
    throw refuse(violation);
  }
  const tolerance = options.clockTolerance ?? DEFAULT_CLOCK_TOLERANCE_SECONDS;
  if (!(claims.iat + tolerance >= Date.parse(request.createdAt) / 1000)) {
    throw refuse("the ID token is older than the approval request");
  }
  if (
    options.acr !== undefined &&
    (typeof claims["acr"] !== "string" || !options.acr.includes(claims["acr"]))
  ) {
    throw refuse("the approver did not authenticate at an accepted acr");
  }
  const by = await approverOf(claims, options.subject);
  const acting = await actingApprover(
    request,
    by,
    options.requireDistinctApprover === true,
    options,
  );
  // Last, so a refusal does not use the token up. The signature is left out of
  // the key: an ECDSA signature has a second valid form.
  const signed = idToken.slice(0, idToken.lastIndexOf("."));
  if (
    options.replay !== undefined &&
    (claims.exp === undefined ||
      !(await claimOnce(
        options.replay,
        `ciba:${sha256Digest(signed)}`,
        claims.exp + tolerance,
      )))
  ) {
    throw refuse("the ID token was already used, or never expires");
  }
  return store.resolve(
    request.token,
    actingVerdict(acting, { status: "approved", by, note: confirmation.note }),
  );
}

async function approverOf(
  claims: IdTokenClaims,
  resolve: CibaApprovalOptions["subject"],
): Promise<Subject> {
  let subject: Subject | null | undefined;
  try {
    subject = await resolve(claims);
  } catch {
    subject = null;
  }
  if (subject === null || subject === undefined || subject.principal === null) {
    throw refuse("the ID token's subject is not a known approver");
  }
  return subject;
}
