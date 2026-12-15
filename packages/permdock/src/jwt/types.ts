import type { StandardSchemaV1 } from "@standard-schema/spec";

import type { ClaimsMap } from "../core/claims-map.ts";
import type { ClientNames } from "../core/clients.ts";
import type { AuthEvent } from "../core/event-types.ts";
import type {
  JwtClaims,
  MembershipSource,
  TokenFailureCause,
  TokenVerifier,
} from "../core/interfaces.ts";
import type { Actor, Principal, Subject } from "../core/subject.ts";
import type { ReplayStore } from "../ssf/types.ts";

export type JwtAlgorithm =
  | "ES256"
  | "PS256"
  | "Ed25519"
  | "RS256"
  | "HS256"
  | "EdDSA"
  | MlDsaAlgorithm;

/** The post-quantum signature algorithms of RFC 9964; never a default. */
export type MlDsaAlgorithm = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";

export type JwtProfile = "fapi2";

export type JsonWebKeySet = {
  readonly keys: readonly Record<string, unknown>[];
};

export type JwtJwks =
  | URL
  | string
  | JsonWebKeySet
  | { readonly secret: Uint8Array | string };

export type DiscoveryInput =
  | string
  | {
      readonly issuer: string;
      readonly metadata?: {
        readonly issuer?: string;
        readonly jwks_uri?: string;
      };
    };

export type JwksCacheOptions = {
  readonly minTtl?: number;
  readonly maxTtl?: number;
  readonly cooldown?: number;
  /**
   * Milliseconds a discovery or JWKS request may take before it counts as
   * failed. Default 5000.
   */
  readonly timeout?: number;
};

/** The bounds of a verifier's `memo`. */
export type TokenMemoOptions = {
  /** The most verified tokens kept; the least recently used goes first. Default 1000. */
  readonly maxEntries?: number;
  /**
   * Milliseconds a verified token is answered without a new signature check. It
   * never outlasts the token's `exp`. Default 60000.
   */
  readonly maxAgeMs?: number;
};

/**
 * A `TokenVerifier` over `jose`. `purgeKeys()` drops the cached discovery
 * document and JWKS, so the next token fetches them: call it after a key
 * rotation instead of waiting for the TTL. It also empties the `memo`.
 */
export type JoseTokenVerifier = TokenVerifier & {
  readonly purgeKeys: () => void;
};

export type JoseTokenVerifierOptions = {
  readonly jwks?: JwtJwks;
  readonly discovery?: DiscoveryInput;
  readonly issuer?: string;
  readonly algorithms?: readonly JwtAlgorithm[];
  readonly typ?: string | readonly string[];
  readonly audience?: string | readonly string[];
  readonly clockTolerance?: number;
  readonly decryptionKeys?: JsonWebKeySet | Record<string, unknown>;
  readonly decryptionAlgorithms?: readonly string[];
  readonly profile?: JwtProfile;
  readonly jwksCache?: JwksCacheOptions;
  readonly fetch?: typeof fetch;
  /**
   * Keeps each verified token, so a token seen again within `maxAgeMs` and
   * before its `exp` is answered without a signature check. Off by default. The
   * verifier object owns the memo: build one verifier and reuse it. A result is
   * deep-frozen, failures are never kept, and a call with other expectations is
   * verified on its own. A key removed from the JWKS, or any revocation, is
   * noticed up to `maxAgeMs` later.
   */
  readonly memo?: boolean | TokenMemoOptions;
};

export type JoseTokenSignerOptions = {
  readonly key: Record<string, unknown> | Uint8Array;
  readonly alg: JwtAlgorithm;
  readonly kid: string;
  /** `iss` of every output; required. */
  readonly issuer: string;
  /**
   * `aud` for an output whose `sign` call names none; without either, `sign`
   * rejects.
   */
  readonly audience?: string | readonly string[];
};

export type JwtDelegationPaths = {
  readonly scopes?: string;
  readonly authorizationDetails?: string;
  readonly access?: string;
};

export type JwtSubjectOptions = Omit<JoseTokenVerifierOptions, "audience"> & {
  /**
   * The `aud` this resource server accepts. Required unless a `verifier` is
   * passed: `false` accepts any audience and must be a deliberate choice.
   */
  readonly audience?: string | readonly string[] | false;
  readonly accept?: "access-token" | "id-token";
  readonly claims?: ClaimsMap;
  readonly groupRoles?: Readonly<Record<string, readonly string[]>>;
  readonly schema?: StandardSchemaV1;
  readonly delegation?: JwtDelegationPaths;
  readonly actor?:
    | {
        readonly from?: "act";
        readonly kind?: string;
        /**
         * Names for client ids (`ClientNames`): the actor gets `client` set to
         * the name of `act.sub`.
         */
        readonly clients?: ClientNames;
      }
    | ((claims: JwtClaims) => Actor | undefined);
  readonly sender?: "none" | "dpop" | "mtls";
  /**
   * With `sender: "dpop"`, rejects a proof `jti` already used by the same key
   * within 60 seconds.
   */
  readonly replay?: ReplayStore;
  readonly memberships?: MembershipSource;
  readonly verifier?: TokenVerifier;
  readonly certificateThumbprint?: string;
  readonly onAuth?: (event: AuthEvent) => void;
  readonly requestId?: string;
};

export type JwtPrincipal = Principal & {
  readonly issuer?: string;
  readonly claims?: Readonly<Record<string, unknown>>;
};

export type DpopProofResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly cause: TokenFailureCause };

/** The principal `subjectFromIntrospection` maps an RFC 7662 response to. */
export type IntrospectionPrincipal = JwtPrincipal;

export type MappedSubject = Subject<JwtPrincipal>;
