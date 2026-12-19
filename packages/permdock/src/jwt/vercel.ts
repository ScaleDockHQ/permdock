import type { StandardSchemaV1 } from "@standard-schema/spec";

import type { AuthEvent } from "../core/event-types.ts";
import type {
  JwtClaims,
  TokenFailureCause,
  TokenVerifier,
} from "../core/interfaces.ts";
import type { Principal, Subject } from "../core/subject.ts";
import type { JoseTokenVerifierOptions } from "./types.ts";

import { compact } from "../core/compact.ts";
import { freezeDeep } from "../core/freeze.ts";
import { anonymousSubject } from "../core/subject.ts";
import { decodeHeader } from "./header.ts";
import { validateCustomClaims } from "./map-claims.ts";
import { joseTokenVerifier } from "./verifier.ts";

const OIDC_ISSUER = "https://oidc.vercel.com";
const PASSPORT_ISSUER = "https://passport.vercel.com";
/** Vercel signs deployment OIDC and Passport tokens with one key set. */
const VERCEL_JWKS = "https://oidc.vercel.com/.well-known/jwks";

/**
 * The request header Vercel sets to the visitor's Passport token. Vercel strips
 * a value the client sends and injects its own.
 */
export const VERCEL_PASSPORT_HEADER = "x-vercel-oidc-passport-token";

/**
 * Default cookie name when `source: { type: "cookie" }` is explicitly selected
 * on `subjectFromVercelPassport`.
 */
export const VERCEL_PASSPORT_COOKIE = "_vercel_passport";

/**
 * Where `subjectFromVercelPassport` reads a token from a `Request` or
 * `Headers`.
 */
export type VercelPassportTransport =
  | "header"
  | {
      readonly type: "cookie";
      /** Cookie name to read (and `<name>.0`, `<name>.1`, … when chunked). */
      readonly name?: string;
    };

type VerifierBase = Omit<
  JoseTokenVerifierOptions,
  "typ" | "issuer" | "audience" | "discovery" | "profile"
> & {
  /**
   * Validates the verified claims; a failure or a Promise is the anonymous
   * subject.
   */
  readonly schema?: StandardSchemaV1;
  readonly verifier?: TokenVerifier;
  readonly onAuth?: (event: AuthEvent) => void;
  readonly requestId?: string;
};

export type VercelOidcSubjectOptions = VerifierBase & {
  /** The `aud` the deployment's token carries (`https://vercel.com/<team>`). */
  readonly audience: string | readonly string[];
  /**
   * A team issuer (`https://oidc.vercel.com/<team>`). Its keys come from OpenID
   * discovery unless `jwks` is set.
   */
  readonly issuer?: string;
};

/**
 * A Vercel deployment: never a user. `owner` and `project` are the team and
 * project ids, which survive a rename.
 */
export type VercelOidcPrincipal = Principal & {
  readonly kind: "workload";
  readonly issuer: string;
  readonly owner?: string;
  readonly project?: string;
  readonly environment?: string;
};

export type VercelPassportSubjectOptions = VerifierBase & {
  /** The team slug; the issuer is `https://passport.vercel.com/<team>`. */
  readonly team: string;
  /** Overrides the issuer `team` derives. */
  readonly issuer?: string;
  /**
   * The project the session was issued for (`project_id`, `prj_…`). For a
   * forwarded token, the source deployment's project, not the receiver's.
   */
  readonly projectId: string;
  /** `production`, `preview` or a custom environment name. */
  readonly environment: string;
  /** The team id (`owner_id`, `team_…`); checked when set. */
  readonly ownerId?: string;
  /** The `aud` to require; Vercel's SDK checks `project_id` instead. */
  readonly audience?: string | readonly string[];
  /** IdP group names (the forwarded `groups` claim) to PermDock roles. */
  readonly groupRoles?: Readonly<Record<string, readonly string[]>>;
  /**
   * Whether the Passport session `sid` has ended. Passport keeps a session
   * valid until it expires; this ends it early. `true`, a throw or a rejection
   * is the anonymous subject.
   */
  readonly sessionEnded?: (sid: string) => boolean | Promise<boolean>;
  /**
   * Where to read the token from a `Request` or `Headers`: `"header"` (default,
   * `x-vercel-oidc-passport-token`) or `{ type: "cookie", name? }` (supporting
   * `<name>` and contiguous chunked `<name>.0`, `<name>.1`, … cookies).
   */
  readonly source?: VercelPassportTransport;
};

/**
 * A person signed in through the team's IdP. `id` is Passport's `sub`, opaque
 * and scoped to the Connect app; key data by `issuer` plus `id`.
 */
export type VercelPassportPrincipal = Principal & {
  readonly kind: "user";
  readonly issuer: string;
  readonly email?: string;
  readonly name?: string;
  readonly groups?: readonly string[];
  readonly session?: string;
};

export type VercelPassportInput = string | Request | Headers | null | undefined;

function text(claims: JwtClaims, key: string): string | undefined {
  const value = Object.hasOwn(claims, key) ? claims[key] : undefined;
  return typeof value === "string" && value !== "" ? value : undefined;
}

function strings(claims: JwtClaims, key: string): readonly string[] {
  const value = Object.hasOwn(claims, key) ? claims[key] : undefined;
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter(
    (item): item is string => typeof item === "string" && item !== "",
  );
}

function decodeCookieValue(raw: string): string {
  const trimmed = raw.trim();
  const unquoted =
    trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')
      ? trimmed.slice(1, -1)
      : trimmed;
  if (!unquoted.includes("%")) {
    return unquoted;
  }
  try {
    return decodeURIComponent(unquoted);
  } catch {
    return unquoted;
  }
}

function cookieTokenOf(
  cookieHeader: string | null,
  cookieName: string,
): string | undefined {
  if (cookieHeader === null || cookieHeader === "" || cookieName === "") {
    return undefined;
  }
  let exact: string | undefined;
  const chunks = new Map<number, string>();
  const prefix = `${cookieName}.`;
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) {
      continue;
    }
    const name = part.slice(0, eq).trim();
    const value = decodeCookieValue(part.slice(eq + 1));
    if (name === cookieName) {
      if (value !== "") {
        exact = value;
      }
      continue;
    }
    if (name.startsWith(prefix)) {
      const suffix = name.slice(prefix.length);
      if (/^(?:0|[1-9]\d*)$/u.test(suffix)) {
        const index = Number(suffix);
        if (chunks.has(index)) {
          return undefined;
        }
        chunks.set(index, value);
      }
    }
  }
  if (exact !== undefined) {
    return exact;
  }
  if (chunks.size === 0) {
    return undefined;
  }
  let combined = "";
  for (let index = 0; index < chunks.size; index += 1) {
    const chunk = chunks.get(index);
    if (chunk === undefined) {
      return undefined;
    }
    combined += chunk;
  }
  return combined === "" ? undefined : combined;
}

function tokenOf(
  input: VercelPassportInput,
  source: VercelPassportTransport = "header",
): string | undefined {
  if (input === undefined || input === null) {
    return undefined;
  }
  if (typeof input === "string") {
    return input;
  }
  const headers = input instanceof Headers ? input : input.headers;
  if (source === "header") {
    return headers.get(VERCEL_PASSPORT_HEADER) ?? undefined;
  }
  return cookieTokenOf(
    headers.get("cookie"),
    source.name ?? VERCEL_PASSPORT_COOKIE,
  );
}

type Verified =
  | { readonly ok: true; readonly claims: JwtClaims }
  | { readonly ok: false; readonly cause: TokenFailureCause };

async function verify(
  token: string,
  options: VerifierBase & {
    readonly issuer?: string;
    readonly audience?: string | readonly string[];
  },
  issuer: string,
  fromDiscovery: boolean,
): Promise<Verified> {
  let verifier: TokenVerifier;
  try {
    verifier =
      options.verifier ??
      joseTokenVerifier(
        fromDiscovery
          ? { ...options, issuer, discovery: issuer }
          : { ...options, issuer, jwks: options.jwks ?? VERCEL_JWKS },
      );
  } catch {
    return { ok: false, cause: "malformed" };
  }
  try {
    const verified = await verifier.verify(
      token,
      compact({
        typ: ["JWT"],
        issuer,
        audience: options.audience,
        clockTolerance: options.clockTolerance,
      }),
    );
    return verified.ok
      ? { ok: true, claims: verified.claims }
      : { ok: false, cause: verified.cause };
  } catch {
    return { ok: false, cause: "malformed" };
  }
}

function denier(
  token: string,
  source: "vercel-oidc" | "vercel-passport",
  issuer: string | undefined,
  options: VerifierBase,
): (cause: TokenFailureCause) => Subject {
  return (cause) => {
    const header = decodeHeader(token);
    options.onAuth?.(
      compact<AuthEvent>({
        reason: "invalid-token",
        cause,
        source,
        kid: header?.kid,
        alg: header?.alg,
        typ: header?.typ,
        issuer,
        requestId: options.requestId,
      }),
    );
    return anonymousSubject();
  };
}

function schemaFails(claims: JwtClaims, schema?: StandardSchemaV1): boolean {
  return schema !== undefined && !validateCustomClaims(claims, schema).ok;
}

/**
 * Resolves a Vercel deployment's OIDC token (`VERCEL_OIDC_TOKEN`, or the
 * `x-vercel-oidc-token` header) into a `workload` principal whose id is `sub`.
 * A Passport token (`typ: "passport"`) is refused: it names a person, not the
 * deployment. Every failure is the anonymous subject, never a throw.
 */
export async function subjectFromVercelOidc(
  token: string | undefined | null,
  options: VercelOidcSubjectOptions,
): Promise<Subject<VercelOidcPrincipal> | Subject> {
  if (token === undefined || token === null || token.length === 0) {
    return anonymousSubject();
  }
  const issuer = options.issuer ?? OIDC_ISSUER;
  const deny = denier(token, "vercel-oidc", issuer, options);
  if (options.audience === undefined || options.audience.length === 0) {
    return deny("wrong-audience");
  }
  const verified = await verify(
    token,
    options,
    issuer,
    options.issuer !== undefined && options.jwks === undefined,
  );
  if (!verified.ok) {
    return deny(verified.cause);
  }
  const { claims } = verified;
  if (text(claims, "typ") === "passport") {
    return deny("wrong-token-type");
  }
  const sub = text(claims, "sub");
  if (sub === undefined || schemaFails(claims, options.schema)) {
    return deny("invalid-claims");
  }
  const principal = compact<VercelOidcPrincipal>({
    id: sub,
    kind: "workload",
    issuer,
    owner: text(claims, "owner_id"),
    project: text(claims, "project_id"),
    environment: text(claims, "environment"),
  });
  return freezeDeep({ principal, context: {} });
}

async function sessionHasEnded(
  sid: string | undefined,
  options: VercelPassportSubjectOptions,
): Promise<boolean> {
  if (options.sessionEnded === undefined) {
    return false;
  }
  if (sid === undefined) {
    return true;
  }
  try {
    return (await options.sessionEnded(sid)) !== false;
  } catch {
    return true;
  }
}

/**
 * Resolves a Vercel Passport token into a `user` principal. Takes the token, or
 * a `Request` or `Headers` to read `x-vercel-oidc-passport-token` from; pass a
 * forwarded `Authorization: Bearer` token as a string. The payload must say
 * `typ: "passport"` and name `projectId` and `environment` (and `ownerId` when
 * set), so a preview session never opens production. Every failure is the
 * anonymous subject, never a throw.
 */
export async function subjectFromVercelPassport(
  input: VercelPassportInput,
  options: VercelPassportSubjectOptions,
): Promise<Subject<VercelPassportPrincipal> | Subject> {
  const token = tokenOf(input, options.source);
  if (token === undefined || token.length === 0) {
    return anonymousSubject();
  }
  const team = typeof options.team === "string" ? options.team : "";
  const issuer =
    options.issuer ??
    (team === "" || team.includes("/")
      ? undefined
      : `${PASSPORT_ISSUER}/${team}`);
  const deny = denier(token, "vercel-passport", issuer, options);
  if (issuer === undefined) {
    return deny("wrong-issuer");
  }
  if (
    typeof options.projectId !== "string" ||
    options.projectId === "" ||
    typeof options.environment !== "string" ||
    options.environment === ""
  ) {
    return deny("invalid-claims");
  }
  const verified = await verify(token, options, issuer, false);
  if (!verified.ok) {
    return deny(verified.cause);
  }
  const { claims } = verified;
  if (text(claims, "typ") !== "passport") {
    return deny("wrong-token-type");
  }
  const sub = text(claims, "sub");
  if (
    sub === undefined ||
    text(claims, "project_id") !== options.projectId ||
    text(claims, "environment") !== options.environment ||
    (options.ownerId !== undefined &&
      text(claims, "owner_id") !== options.ownerId) ||
    schemaFails(claims, options.schema)
  ) {
    return deny("invalid-claims");
  }
  const sid = text(claims, "sid");
  if (await sessionHasEnded(sid, options)) {
    return deny("invalid-claims");
  }
  const groups = strings(claims, "groups");
  const roles = [
    ...new Set(
      groups.flatMap((group) =>
        options.groupRoles !== undefined &&
        Object.hasOwn(options.groupRoles, group)
          ? (options.groupRoles[group] ?? [])
          : [],
      ),
    ),
  ];
  const principal = compact<VercelPassportPrincipal>({
    id: sub,
    kind: "user",
    issuer,
    email:
      claims["email_verified"] === true ? text(claims, "email") : undefined,
    name: text(claims, "name"),
    groups: groups.length === 0 ? undefined : groups,
    roles: roles.length === 0 ? undefined : roles,
    session: sid,
  });
  return freezeDeep({ principal, context: {} });
}
