import type { JwtClaims, TokenFailureCause } from "../core/interfaces.ts";
import type { Principal } from "../core/subject.ts";
import type {
  JsonWebKeySet,
  JwksCacheOptions,
  JoseTokenVerifier,
  JwtAlgorithm,
} from "./types.ts";

import { compact, isRecord } from "../core/compact.ts";
import { fail } from "./config.ts";
import { decodeClaims } from "./header.ts";
import { joseTokenVerifier } from "./verifier.ts";

/**
 * A running workload, never a user. `id` is the whole workload identifier
 * (`spiffe://example.org/ns/prod/sa/reports`), `issuer` the identifier of its
 * trust domain (`spiffe://example.org`).
 */
export type WorkloadPrincipal = Principal & {
  readonly kind: "workload";
  readonly issuer: string;
  readonly trustDomain: string;
};

export type WorkloadTrustOptions = {
  /**
   * The keys of each trust domain you accept, by its name (`example.org`): a
   * SPIFFE bundle or a JWKS, as keys or as the URL that serves them. A
   * credential of any other trust domain is refused.
   */
  readonly trustDomains: Readonly<Record<string, string | URL | JsonWebKeySet>>;
  readonly jwksCache?: JwksCacheOptions;
  readonly fetch?: typeof fetch;
};

type Credential = "jwt-svid" | "wit";

export type VerifiedWorkload =
  | {
      readonly ok: true;
      readonly principal: WorkloadPrincipal;
      readonly claims: JwtClaims;
    }
  | { readonly ok: false; readonly cause: TokenFailureCause };

/** Trust anchors by trust domain. Create it once and reuse it: it caches keys. */
export type WorkloadTrust = {
  verify: (
    token: string,
    credential: Credential,
    expectations: {
      readonly typ?: readonly string[];
      readonly audience?: string | readonly string[];
      readonly clockTolerance?: number;
    },
  ) => Promise<VerifiedWorkload>;
};

const ALGORITHMS: readonly JwtAlgorithm[] = [
  "ES256",
  "RS256",
  "PS256",
  "Ed25519",
];
/** The `use` of a bundle entry that may sign each credential. */
const USES: Readonly<Record<Credential, ReadonlySet<unknown>>> = {
  "jwt-svid": new Set(["jwt-svid"]),
  wit: new Set(["wit-svid", "sig", undefined]),
};
const MAX_IDENTIFIER = 2048;
const TRUST_DOMAIN = /^[a-z0-9._-]{1,255}$/u;
const SPIFFE_PATH = /^(?:\/(?!\.{1,2}(?:\/|$))[A-Za-z0-9._-]+)+$/u;
// RFC 3986 path characters; a percent must start an escape.
const URI_PATH = /^(?:\/(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})*)*$/u;

/**
 * Splits a workload identifier (SPIFFE ID sections 2.1 to 2.3,
 * draft-ietf-wimse-identifier section 4.1) into its scheme and trust domain.
 * `undefined` for a query, a fragment, a port, user information, an upper-case
 * trust domain, or no path: a trust domain alone names no workload.
 */
export function workloadIdentifier(
  value: unknown,
): { readonly scheme: string; readonly trustDomain: string } | undefined {
  if (typeof value !== "string" || value.length > MAX_IDENTIFIER) {
    return undefined;
  }
  const parts = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)(\/[^?#]*)$/u.exec(value);
  const [, scheme, trustDomain, path] = parts ?? [];
  if (
    scheme === undefined ||
    trustDomain === undefined ||
    path === undefined ||
    path === "/" ||
    !TRUST_DOMAIN.test(trustDomain) ||
    !(scheme === "spiffe" ? SPIFFE_PATH : URI_PATH).test(path)
  ) {
    return undefined;
  }
  return { scheme, trustDomain };
}

/**
 * The keys of a bundle that may sign `credential`. `use` is dropped, because a
 * SPIFFE value such as `jwt-svid` is not one a JOSE library accepts.
 */
function keysFor(bundle: unknown, credential: Credential): JsonWebKeySet {
  const keys =
    isRecord(bundle) && Array.isArray(bundle["keys"]) ? bundle["keys"] : [];
  return {
    keys: keys
      .filter(isRecord)
      .filter((key) => USES[credential].has(key["use"]))
      .map(({ use: _use, ...key }) => key),
  };
}

function verifierFor(
  source: string | URL | JsonWebKeySet,
  credential: Credential,
  options: WorkloadTrustOptions,
): JoseTokenVerifier {
  if (typeof source !== "string" && !(source instanceof URL)) {
    return joseTokenVerifier({
      jwks: keysFor(source, credential),
      algorithms: ALGORITHMS,
    });
  }
  const load = options.fetch ?? globalThis.fetch.bind(globalThis);
  return joseTokenVerifier(
    compact({
      jwks: source,
      algorithms: ALGORITHMS,
      jwksCache: options.jwksCache,
      fetch: async (input: string | URL | Request, init?: RequestInit) => {
        const response = await load(input, init);
        return response.ok
          ? Response.json(keysFor(await response.json(), credential), {
              headers: {
                "cache-control": response.headers.get("cache-control") ?? "",
              },
            })
          : response;
      },
    }),
  );
}

/**
 * The trust anchors `subjectFromJwtSvid` and `subjectFromWimse` check a
 * credential against. Each trust domain has its own keys, and the domain in
 * `sub` picks them, so one domain can never sign for another.
 */
export function workloadTrust(options: WorkloadTrustOptions): WorkloadTrust {
  const domains = Object.entries(options.trustDomains);
  if (domains.length === 0) {
    throw new TypeError("PermDock: workloadTrust needs a trust domain");
  }
  const verifiers = new Map<string, Record<Credential, JoseTokenVerifier>>();
  for (const [name, source] of domains) {
    if (!TRUST_DOMAIN.test(name)) {
      throw new TypeError(
        `PermDock: '${name}' is not a trust domain name; write example.org, without a scheme`,
      );
    }
    verifiers.set(name, {
      "jwt-svid": verifierFor(source, "jwt-svid", options),
      wit: verifierFor(source, "wit", options),
    });
  }
  return Object.freeze({
    async verify(
      token: string,
      credential: Credential,
      expectations: Parameters<WorkloadTrust["verify"]>[2],
    ): Promise<VerifiedWorkload> {
      // Unverified, and read only to choose the keys the signature must match.
      const sub = decodeClaims(token)?.["sub"];
      const identifier = workloadIdentifier(sub);
      if (typeof sub !== "string" || identifier === undefined) {
        return fail("invalid-claims");
      }
      const { scheme, trustDomain } = identifier;
      const verifier = verifiers.get(trustDomain)?.[credential];
      if (verifier === undefined) {
        return fail("wrong-issuer");
      }
      const verified = await verifier.verify(token, expectations);
      if (!verified.ok) {
        return verified;
      }
      return verified.claims.sub === sub
        ? {
            ok: true,
            claims: verified.claims,
            principal: {
              id: sub,
              kind: "workload",
              issuer: `${scheme}://${trustDomain}`,
              trustDomain,
            },
          }
        : fail("invalid-claims");
    },
  });
}
