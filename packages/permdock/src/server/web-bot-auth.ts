import type { ProblemDetails } from "../core/errors.ts";
import type { Actor, JsonWebKeyLike } from "../core/subject.ts";
import type { Instant } from "../core/time.ts";
import type { MessageSignature } from "./message-signature.ts";
import type { Item } from "./structured-fields.ts";

import { compact } from "../core/compact.ts";
import { secondsAt } from "../core/time.ts";
import {
  algorithmFromJwk,
  parseSignatureInput,
  signatureBase,
  signatureBytes,
  verifyBytes,
} from "./message-signature.ts";
import { PROBLEM_BASE, problemResponse } from "./problem.ts";
import {
  parseDictionary,
  parseItemField,
  stringOf,
} from "./structured-fields.ts";

const DEFAULT_MAX_AGE = 300;
const FUTURE_SKEW = 60;
const WEB_BOT_AUTH_TAG = "web-bot-auth";
const SIGNATURE_AGENT = "signature-agent";

/** Signatures one request may have checked; each can cost a directory fetch. */
const MAX_SIGNATURES = 5;

export type WebBotAuthJwk = JsonWebKeyLike & {
  readonly kid?: string;
  readonly crv?: string;
};

/**
 * A key and the URL it was read from. Only a lookup that read the key from that
 * URL itself returns this: `agent` becomes `actor.id`.
 */
export type WebBotAuthResolvedKey = {
  readonly key: WebBotAuthJwk;
  readonly agent: string;
};

type WebBotAuthKeyMatch = WebBotAuthJwk | WebBotAuthResolvedKey | undefined;

/**
 * Finds the key of a signature. `agent` is the `Signature-Agent` URL the
 * signature covers and `agentType` its discovery type (`directory` when the
 * member names none): a claim, until the lookup has read the key from it. A
 * bare JWK leaves the signer identified by its `keyid`.
 */
export type WebBotAuthKeyLookup = (input: {
  readonly request: Request;
  readonly keyid: string;
  readonly agent: string | undefined;
  readonly agentType?: string;
}) => WebBotAuthKeyMatch | Promise<WebBotAuthKeyMatch>;

export type WebBotAuthKeys = { readonly lookup: WebBotAuthKeyLookup };

export type WebBotAuthOptions = {
  readonly verify?: boolean;
  readonly keys: WebBotAuthKeys | WebBotAuthKeyLookup;
  readonly required?: boolean;
  readonly maxAge?: number;
  /** The clock; defaults to the system clock. */
  readonly now?: () => Instant;
};

/**
 * An adapter's `webBotAuth` option: `webBotAuthVerifier(options)`, so an app
 * without it does not bundle RFC 9421 verification.
 */
export type WebBotAuthVerifier = {
  readonly name?: string;
  /**
   * The verified signer as an actor, `undefined` for an unsigned request;
   * throws `InvalidSignatureError` for a bad signature.
   */
  verify: (request: Request) => Promise<Actor | undefined>;
};

export class InvalidSignatureError extends Error {
  public override readonly name = "InvalidSignatureError" as const;
  public readonly response: Response;

  public constructor(response: Response) {
    super("Web Bot Auth signature was rejected");
    this.response = response;
  }
}

export function invalidSignatureResponse(error: unknown): Response | undefined {
  return error instanceof InvalidSignatureError ? error.response : undefined;
}

export function invalidSignatureProblem(detail: string): Response {
  return problemResponse(
    compact<ProblemDetails>({
      type: `${PROBLEM_BASE}/invalid-signature`,
      title: "Invalid signature",
      status: 403,
      detail,
    }),
  );
}

/**
 * Verifies Web Bot Auth requests (draft-ietf-webbotauth-httpsig-protocol-00):
 * an RFC 9421 signature tagged `web-bot-auth` that covers `@authority` or
 * `@target-uri`, and its own `Signature-Agent` member when the request sends
 * that header. With several tagged signatures the first that verifies names the
 * actor.
 */
export function webBotAuthVerifier(
  options?: WebBotAuthOptions,
): WebBotAuthVerifier {
  return Object.freeze({
    name: "web-bot-auth",
    verify: (request: Request) => verifySignature(request, options, true),
  });
}

/** RFC 9421 verification without the Web Bot Auth profile checks. */
export function verifyMessageSignature(
  request: Request,
  options: WebBotAuthOptions | undefined,
): Promise<Actor | undefined> {
  return verifySignature(request, options, false);
}

async function verifySignature(
  request: Request,
  options: WebBotAuthOptions | undefined,
  profile: boolean,
): Promise<Actor | undefined> {
  if (options === undefined || options.verify === false) {
    return undefined;
  }
  const signatureInput = request.headers.get("Signature-Input");
  if (signatureInput === null) {
    if (options.required === true) {
      throw reject("Signature-Input is required");
    }
    return undefined;
  }
  const declared = parseSignatureInput(signatureInput);
  const signatureHeader = request.headers.get("Signature");
  if (declared === undefined || signatureHeader === null) {
    throw reject("Signature-Input could not be parsed");
  }
  const candidates = profile
    ? declared
        .filter((signature) => signature.tag === WEB_BOT_AUTH_TAG)
        .slice(0, MAX_SIGNATURES)
    : declared.slice(0, 1);
  const actor = await firstVerified(candidates, (signature) => {
    const violation = profile
      ? profileViolation(request, signature)
      : undefined;
    if (violation !== undefined) {
      throw reject(violation);
    }
    return verifyOne(request, options, signature, signatureHeader);
  });
  return actor;
}

/** The actor of the first signature that verifies, or the first one's refusal. */
async function firstVerified(
  signatures: readonly MessageSignature[],
  verify: (signature: MessageSignature) => Promise<Actor>,
): Promise<Actor> {
  const [signature, ...rest] = signatures;
  if (signature === undefined) {
    throw reject(`Signature-Input tag must be "${WEB_BOT_AUTH_TAG}"`);
  }
  try {
    return await verify(signature);
  } catch (error) {
    if (rest.length === 0) {
      throw error;
    }
    const actor = await firstVerified(rest, verify).catch(() => {
      throw error;
    });
    return actor;
  }
}

function assertFresh(
  signature: MessageSignature,
  options: WebBotAuthOptions,
): void {
  const now = secondsAt(options.now?.());
  if (signature.created === undefined) {
    throw reject("Signature-Input created is required");
  }
  if (signature.created > now + FUTURE_SKEW) {
    throw reject("Signature-Input created is in the future");
  }
  if (now - signature.created > (options.maxAge ?? DEFAULT_MAX_AGE)) {
    throw reject("Signature-Input created is too old");
  }
  if (signature.expires !== undefined && signature.expires < now) {
    throw reject("Signature-Input expires is in the past");
  }
}

async function verifyOne(
  request: Request,
  options: WebBotAuthOptions,
  signature: MessageSignature,
  signatureHeader: string,
): Promise<Actor> {
  const bytes = signatureBytes(signatureHeader, signature.label);
  if (bytes === undefined) {
    throw reject("Signature could not be parsed");
  }
  assertFresh(signature, options);
  const { keyid } = signature;
  if (keyid === undefined) {
    throw reject("Signature-Input keyid is required");
  }
  const { key, agent } = await lookUpKey(request, options, signature, keyid);
  const base = signatureBase(request, signature);
  if (base === undefined) {
    throw reject("signed components could not be covered");
  }
  const alg = signature.alg ?? algorithmFromJwk(key);
  if (alg === undefined) {
    throw reject("signature algorithm is not supported");
  }
  if (!(await verifyBytes(key, alg, bytes, base))) {
    throw reject("HTTP Message Signature did not verify");
  }
  return Object.freeze({ id: agent ?? keyid, kind: "web-bot-auth", keyid });
}

function isResolvedKey(
  match: WebBotAuthJwk | WebBotAuthResolvedKey,
): match is WebBotAuthResolvedKey {
  return (
    typeof match.agent === "string" &&
    typeof match.key === "object" &&
    match.key !== null
  );
}

async function lookUpKey(
  request: Request,
  options: WebBotAuthOptions,
  signature: MessageSignature,
  keyid: string,
): Promise<{ readonly key: WebBotAuthJwk; readonly agent?: string }> {
  const lookup =
    typeof options.keys === "function" ? options.keys : options.keys.lookup;
  const claimed = claimedAgent(request, signature);
  let match: WebBotAuthKeyMatch;
  try {
    match = await lookup({
      request,
      keyid,
      agent: claimed?.url,
      ...(claimed === undefined ? {} : { agentType: claimed.type }),
    });
  } catch {
    throw reject("Web Bot Auth key lookup failed");
  }
  if (match === undefined) {
    throw reject("Web Bot Auth key was not found");
  }
  return isResolvedKey(match) ? match : { key: match };
}

function profileViolation(
  request: Request,
  { components }: MessageSignature,
): string | undefined {
  const covers = (name: string): boolean =>
    components.some((component) => component.name === name);
  if (!covers("@authority") && !covers("@target-uri")) {
    return "Signature-Input must cover @authority or @target-uri";
  }
  if (request.headers.has("Signature-Agent") && !covers(SIGNATURE_AGENT)) {
    return "Signature-Input must cover signature-agent";
  }
  return undefined;
}

/**
 * The `Signature-Agent` member this signature covers (sections 5.2.1 and
 * 5.2.2): the one under its own label, or the only one it covers. A bare string
 * is the form earlier drafts sent. A member the signature does not cover is
 * never used.
 */
function claimedAgent(
  request: Request,
  { label, components }: MessageSignature,
): { readonly url: string; readonly type: string } | undefined {
  const header = request.headers.get("Signature-Agent");
  const covered = components.filter(({ name }) => name === SIGNATURE_AGENT);
  if (header === null || covered.length === 0) {
    return undefined;
  }
  const bare = stringOf(parseItemField(header)?.bare);
  if (bare !== undefined) {
    return { url: bare, type: "directory" };
  }
  const keys = covered.map(({ params }) => stringOf(params.get("key")));
  const own = keys.includes(label) || keys.includes(undefined);
  const key = own ? label : keys.length === 1 ? keys[0] : undefined;
  const member =
    key === undefined ? undefined : parseDictionary(header)?.get(key);
  return member === undefined || "items" in member
    ? undefined
    : agentOf(member);
}

function agentOf({
  bare,
  params,
}: Item): { readonly url: string; readonly type: string } | undefined {
  const url = stringOf(bare);
  const type = params.get("type");
  if (url === undefined || (type !== undefined && type.kind !== "token")) {
    return undefined;
  }
  return { url, type: type === undefined ? "directory" : String(type.value) };
}

function reject(detail: string): InvalidSignatureError {
  return new InvalidSignatureError(invalidSignatureProblem(detail));
}
