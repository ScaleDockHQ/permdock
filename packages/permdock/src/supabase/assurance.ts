import type { AssuranceGrantee } from "../core/grantee.ts";
import type { Assurance } from "../core/subject.ts";

import { isRecord } from "../core/compact.ts";
import { assurance } from "../core/grantee.ts";

/**
 * The `amr` methods Supabase Auth writes, as it names them. Supabase's `amr`
 * claim is a list of `{ method, timestamp }` objects; `subjectFromSupabase`
 * copies each `method` into `principal.assurance.amr` unchanged, so a method
 * missing here still reaches a policy as a plain string.
 *
 * The list is every `AuthenticationMethod` that supabase/auth (at 0c8e2523)
 * passes to `AddClaimToSession`. `invite` and `token_refresh` are left out: an
 * invite link has no flow state that issues a session, and `token_refresh` only
 * reaches the custom access token hook. TOTP is `totp`; only Auth v2.19.0 and
 * v2.19.1 (October 2022) wrote `mfa/totp`. Auth keeps a session's stored
 * methods, so a session from those releases can still carry `mfa/totp`; it
 * passes through as a plain string, and `supabaseMfa()` reads `aal`, not the
 * method, so it treats such a session like any other `aal2` session.
 *
 * auth-js's `AMRMethod` lacks `passkey`, `recovery`, `email/signup` and
 * `email_change` (supabase/supabase-js#3046, fixed by
 * supabase/supabase-js#3047).
 */
export const SUPABASE_AMR: Readonly<{
  password: "password";
  otp: "otp";
  magicLink: "magiclink";
  oauth: "oauth";
  sso: "sso/saml";
  web3: "web3";
  anonymous: "anonymous";
  recovery: "recovery";
  emailSignup: "email/signup";
  emailChange: "email_change";
  passkey: "passkey";
  totp: "totp";
  phone: "mfa/phone";
  webauthn: "mfa/webauthn";
  recoveryCode: "mfa/recovery_code";
  oauthProvider: "oauth_provider/authorization_code";
}> = Object.freeze({
  password: "password",
  otp: "otp",
  magicLink: "magiclink",
  oauth: "oauth",
  sso: "sso/saml",
  web3: "web3",
  anonymous: "anonymous",
  /** A password recovery link or code (`resetPasswordForEmail`, PKCE flow). */
  recovery: "recovery",
  /** An email confirmation link or code after `signUp` (PKCE flow). */
  emailSignup: "email/signup",
  /** An email change confirmation link or code (`updateUser`, PKCE flow). */
  emailChange: "email_change",
  /** Passkey sign-in (`signInWithPasskey`); the session stays at `aal1`. */
  passkey: "passkey",
  /** An MFA step with a TOTP factor; the session moves to `aal2`. */
  totp: "totp",
  /** An MFA step with a phone factor; the session moves to `aal2`. */
  phone: "mfa/phone",
  /** An MFA step with a WebAuthn factor; the session moves to `aal2`. */
  webauthn: "mfa/webauthn",
  /** An MFA step with a recovery code; the session moves to `aal2`. */
  recoveryCode: "mfa/recovery_code",
  /**
   * A token the Supabase OAuth 2.1 server issued to a third-party client
   * through the authorization code grant.
   */
  oauthProvider: "oauth_provider/authorization_code",
} as const);

/** RFC 8176 `mfa`, added to `amr` when Supabase reports `aal2`. */
const MULTI_FACTOR = "mfa";

/**
 * `principal.assurance` from Supabase claims: `acr` is `aal`, `amr` is each
 * `amr[].method` (plus RFC 8176 `mfa` at `aal2`), and `authTime` is the latest
 * `amr[].timestamp`, the last time the user proved a method. Plain string
 * entries (an RFC 8176 `amr` a custom hook wrote) are kept as they are.
 */
export function supabaseAssurance(
  claims: Record<string, unknown>,
): Assurance | undefined {
  const aal = typeof claims["aal"] === "string" ? claims["aal"] : undefined;
  const entries = Array.isArray(claims["amr"]) ? claims["amr"] : [];
  const methods = new Set<string>();
  let authTime: number | undefined;
  for (const entry of entries) {
    if (typeof entry === "string") {
      if (entry !== "") {
        methods.add(entry);
      }
      continue;
    }
    if (!isRecord(entry)) {
      continue;
    }
    const method = entry["method"];
    if (typeof method === "string" && method !== "") {
      methods.add(method);
    }
    const timestamp = entry["timestamp"];
    if (
      typeof timestamp === "number" &&
      Number.isFinite(timestamp) &&
      (authTime === undefined || timestamp > authTime)
    ) {
      authTime = timestamp;
    }
  }
  if (aal === "aal2") {
    methods.add(MULTI_FACTOR);
  }
  if (aal === undefined && methods.size === 0 && authTime === undefined) {
    return undefined;
  }
  return {
    ...(aal === undefined ? {} : { acr: aal }),
    ...(methods.size === 0 ? {} : { amr: [...methods].toSorted() }),
    ...(authTime === undefined ? {} : { authTime }),
  };
}

type FreshnessOptions = {
  /** Seconds since the user last proved a method (`amr[].timestamp`). */
  readonly maxAge?: number;
};

/**
 * An `assurance()` grantee for a Supabase session that completed MFA (`aal2`),
 * optionally within `maxAge` seconds. Use it in `to`, an approval's `by`, or a
 * break-glass `requires.assurance`; a subject without it is denied with
 * `insufficient-user-authentication`. the RLS generator compiles it on the
 * supabase dialect.
 */
export function supabaseMfa(options: FreshnessOptions = {}): AssuranceGrantee {
  return assurance({
    acr: "aal2",
    ...(options.maxAge === undefined ? {} : { maxAge: options.maxAge }),
  });
}

/**
 * An `assurance()` grantee for a Supabase session signed in with a passkey
 * (`amr` method `passkey`), optionally within `maxAge` seconds. Supabase keeps
 * a passkey sign-in at `aal1`, so combine it with `supabaseMfa()` in an array
 * when both are needed.
 */
export function supabasePasskey(
  options: FreshnessOptions = {},
): AssuranceGrantee {
  return assurance({
    amr: SUPABASE_AMR.passkey,
    ...(options.maxAge === undefined ? {} : { maxAge: options.maxAge }),
  });
}

export function supabaseRecentSignIn(options: {
  readonly maxAge: number;
}): AssuranceGrantee {
  if (!Number.isFinite(options.maxAge) || options.maxAge < 0) {
    throw new TypeError(
      "PermDock: supabaseRecentSignIn needs maxAge, a non-negative number of seconds",
    );
  }
  return assurance({ maxAge: options.maxAge });
}
