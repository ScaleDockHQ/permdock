import type { JwtClaims, TokenFailureCause } from "../core/interfaces.ts";
import type { StatusList } from "./status-list.ts";
import type {
  JoseTokenVerifier,
  JsonWebKeySet,
  JwksCacheOptions,
  JwtAlgorithm,
} from "./types.ts";

import { compact, isReadonlyArray } from "../core/compact.ts";
import { nowSeconds } from "../core/time.ts";
import { timeoutSignal } from "../core/timeout.ts";
import { readBodyText } from "../server/body-text.ts";
import { fail } from "./config.ts";
import { decodeClaims, decodeHeader } from "./header.ts";
import { loadJose } from "./load-jose.ts";
import { readStatusList, statusAt, statusReference } from "./status-list.ts";
import { joseTokenVerifier } from "./verifier.ts";

type CredentialTrustBase = {
  readonly jwksCache?: JwksCacheOptions;
  readonly fetch?: typeof fetch;
};

/** Who may issue credentials. One mechanism, so a token never picks it. */
export type CredentialTrustOptions = CredentialTrustBase &
  (
    | {
        /**
         * The keys of each issuer you accept, by its `iss`: a JWKS, or the URL
         * that serves one.
         */
        readonly issuers: Readonly<
          Record<string, string | URL | JsonWebKeySet>
        >;
        readonly certificates?: never;
      }
    | {
        /**
         * Validates an `x5c` chain (base64 DER, the signing certificate first)
         * against your trust anchors, and returns the name of the issuer, or
         * `null` to refuse it. HAIP 1.0 requires this mechanism. `purpose` is
         * `status` for the certificate of a Status List Token.
         */
        readonly certificates: (
          chain: readonly string[],
          purpose: "credential" | "status",
        ) => string | null | Promise<string | null>;
        readonly issuers?: never;
      }
  );

export type VerifiedCredential =
  | { readonly ok: true; readonly issuer: string; readonly claims: JwtClaims }
  | { readonly ok: false; readonly cause: TokenFailureCause };

/** The issuers of credentials you accept. Create it once: it caches keys. */
export type CredentialTrust = {
  /** The signature of an issuer-signed JWT, and who signed it. */
  readonly verify: (
    jwt: string,
    clockTolerance?: number,
  ) => Promise<VerifiedCredential>;
  /**
   * The state of a credential of `issuer` in the Status List its `status` claim
   * names. `unknown` when the list cannot be read or trusted.
   */
  readonly status: (
    status: unknown,
    issuer: string,
  ) => Promise<"valid" | "revoked" | "unknown">;
};

const CREDENTIAL_TYP = ["dc+sd-jwt"];
const STATUS_TYP = ["statuslist+jwt"];
const ALGORITHMS: readonly JwtAlgorithm[] = [
  "ES256",
  "PS256",
  "RS256",
  "Ed25519",
];
const MAX_CHAIN = 10;
const STATUS_TIMEOUT_MS = 5000;
const MAX_STATUS_BYTES = 4_194_304;
const MAX_LISTS = 10;
/** Seconds a Status List is reused: its `ttl`, within these bounds. */
const DEFAULT_TTL = 300;
const MAX_TTL = 3600;

/** A verifier over the key of the first certificate of `chain`. */
async function certificateVerifier(
  chain: readonly string[],
  alg: string,
  kid: string | undefined,
): Promise<JoseTokenVerifier> {
  const jose = await loadJose();
  const key = await jose.importX509(
    `-----BEGIN CERTIFICATE-----\n${chain[0] ?? ""}\n-----END CERTIFICATE-----`,
    alg,
    { extractable: true },
  );
  return joseTokenVerifier({
    jwks: { keys: [{ ...(await jose.exportJWK(key)), ...compact({ kid }) }] },
    algorithms: ALGORITHMS,
  });
}

function chainOf(value: unknown): readonly string[] | undefined {
  return isReadonlyArray(value) &&
    value.length > 0 &&
    value.length <= MAX_CHAIN &&
    value.every(
      (item): item is string =>
        typeof item === "string" && /^[A-Za-z0-9+/]+={0,2}$/u.test(item),
    )
    ? value
    : undefined;
}

/**
 * The issuers `verifyPresentation` accepts, and where it checks revocation.
 * Throws a `TypeError` when neither or both mechanisms are configured.
 */
export function credentialTrust(
  options: CredentialTrustOptions,
): CredentialTrust {
  const { certificates, issuers } = options;
  const verifiers = new Map(
    Object.entries(issuers ?? {}).map(([issuer, jwks]) => [
      issuer,
      joseTokenVerifier(
        compact({
          jwks,
          algorithms: ALGORITHMS,
          jwksCache: options.jwksCache,
          fetch: options.fetch,
        }),
      ),
    ]),
  );
  if ((certificates === undefined) === (verifiers.size === 0)) {
    throw new TypeError(
      "PermDock: credentialTrust needs issuers with their keys, or certificates",
    );
  }
  const load = options.fetch ?? globalThis.fetch.bind(globalThis);

  async function signer(
    jwt: string,
    purpose: "credential" | "status",
    issuer: unknown,
  ): Promise<
    | { readonly issuer: string; readonly verifier: JoseTokenVerifier }
    | undefined
  > {
    if (certificates === undefined) {
      const verifier =
        typeof issuer === "string" ? verifiers.get(issuer) : undefined;
      return typeof issuer === "string" && verifier !== undefined
        ? { issuer, verifier }
        : undefined;
    }
    const header = decodeHeader(jwt);
    const chain = chainOf(header?.["x5c"]);
    const name =
      chain === undefined ? null : await certificates(chain, purpose);
    return chain === undefined || typeof name !== "string" || name === ""
      ? undefined
      : {
          issuer: name,
          verifier: await certificateVerifier(
            chain,
            header?.alg ?? "",
            header?.kid,
          ),
        };
  }

  type Cached = { readonly list: StatusList; readonly until: number };
  const lists = new Map<string, Cached>();

  async function loadList(
    uri: string,
    issuer: string,
  ): Promise<StatusList | undefined> {
    const response = await load(uri, {
      headers: { accept: "application/statuslist+jwt" },
      redirect: "manual",
      signal: timeoutSignal(STATUS_TIMEOUT_MS),
    });
    const body =
      response.status === 200
        ? await readBodyText(response, MAX_STATUS_BYTES)
        : undefined;
    if (body?.ok !== true) {
      return undefined;
    }
    const token = body.text.trim();
    const trusted = await signer(token, "status", issuer);
    const verified = await trusted?.verifier.verify(token, { typ: STATUS_TYP });
    if (verified?.ok !== true || verified.claims.sub !== uri) {
      return undefined;
    }
    const list = await readStatusList(verified.claims);
    if (list === undefined) {
      return undefined;
    }
    const now = nowSeconds();
    const { ttl, exp } = verified.claims;
    const lifetime = typeof ttl === "number" && ttl > 0 ? ttl : DEFAULT_TTL;
    lists.set(`${issuer}\u0000${uri}`, {
      list,
      until: Math.min(now + Math.min(lifetime, MAX_TTL), exp ?? Infinity),
    });
    const [oldest] = lists.keys();
    if (lists.size > MAX_LISTS && oldest !== undefined) {
      lists.delete(oldest);
    }
    return list;
  }

  return Object.freeze({
    async verify(
      jwt: string,
      clockTolerance?: number,
    ): Promise<VerifiedCredential> {
      try {
        // Unverified, and read only to choose the keys the signature must match.
        const trusted = await signer(
          jwt,
          "credential",
          decodeClaims(jwt)?.["iss"],
        );
        if (trusted === undefined) {
          return fail("wrong-issuer");
        }
        const verified = await trusted.verifier.verify(
          jwt,
          compact({ typ: CREDENTIAL_TYP, clockTolerance }),
        );
        return verified.ok
          ? { ok: true, issuer: trusted.issuer, claims: verified.claims }
          : verified;
      } catch {
        return fail("malformed");
      }
    },
    async status(
      status: unknown,
      issuer: string,
    ): Promise<"valid" | "revoked" | "unknown"> {
      const reference = statusReference(status);
      if (reference === undefined) {
        return "unknown";
      }
      const { uri, index } = reference;
      const cached = lists.get(`${issuer}\u0000${uri}`);
      try {
        const list =
          cached !== undefined && cached.until > nowSeconds()
            ? cached.list
            : await loadList(uri, issuer);
        const value = list === undefined ? undefined : statusAt(list, index);
        return value === undefined
          ? "unknown"
          : value === 0
            ? "valid"
            : "revoked";
      } catch {
        return "unknown";
      }
    },
  });
}
