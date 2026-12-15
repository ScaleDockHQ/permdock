import type { StandardSchemaV1 } from "@standard-schema/spec";

import type { TokenFailureCause } from "../core/interfaces.ts";
import type { VerifiedClaims } from "../core/subject.ts";
import type { CredentialTrust } from "./credential-trust.ts";
import type { JwtAlgorithm } from "./types.ts";

import { DEFAULT_CLOCK_TOLERANCE_SECONDS } from "../core/clock-tolerance.ts";
import { compact, isReadonlyArray, isRecord } from "../core/compact.ts";
import { freezeDeep } from "../core/freeze.ts";
import { validateRecord } from "../core/thenable.ts";
import { nowSeconds } from "../core/time.ts";
import { decodeHeader } from "./header.ts";
import { PRIVATE_MEMBERS } from "./jwk.ts";
import { discloseClaims, sdHash, splitSdJwt } from "./sd-jwt.ts";
import { joseTokenVerifier } from "./verifier.ts";

/** What one credential query of your `dcql_query` asked for. */
export type CredentialRequirement = {
  readonly trust: CredentialTrust;
  /** The credential types you accept, as in `vct_values`. */
  readonly vct: string | readonly string[];
  /** `trust_framework` of the result: the rules the issuer works under. */
  readonly trustFramework: string;
  /**
   * Validates the disclosed claims and gives the result its `claims`. Use it to
   * require every claim you asked for: a wallet may send fewer.
   */
  readonly schema?: StandardSchemaV1;
  /** Accept a response without this credential. Default `false`. */
  readonly optional?: boolean;
};

export type PresentationOptions = {
  /** The `nonce` of your request. Use each one for one response only. */
  readonly nonce: string;
  /**
   * The `client_id` of your request with its prefix, or `origin:<origin>` for a
   * request over the Digital Credentials API.
   */
  readonly audience: string;
  /** By the `id` of each credential query in your `dcql_query`. */
  readonly credentials: Readonly<Record<string, CredentialRequirement>>;
  /** Seconds since the wallet signed the presentation; default 300. */
  readonly maxProofAge?: number;
  readonly clockTolerance?: number;
};

export type PresentationFailureCause =
  | TokenFailureCause
  /** The response does not have the credentials the request asked for. */
  | "credentials-mismatch"
  /** No Key Binding JWT, or not one of this holder for this request. */
  | "holder-binding-invalid"
  | "credential-revoked"
  /** The Status List could not be read or trusted. */
  | "status-unavailable";

export type PresentationResult =
  | {
      readonly ok: true;
      /** Goes into `principal.assurance.verified`. */
      readonly verified: readonly VerifiedClaims[];
      /** Epoch seconds: the first `exp` of the credentials, if one has it. */
      readonly expiresAt?: number;
    }
  | {
      readonly ok: false;
      readonly cause: PresentationFailureCause;
      /** The `id` of the credential query that failed. */
      readonly credential?: string;
    };

type Json = Readonly<Record<string, unknown>>;
type Checked =
  | {
      readonly ok: true;
      readonly entry: VerifiedClaims;
      readonly exp: number | undefined;
    }
  | { readonly ok: false; readonly cause: PresentationFailureCause };

const MAX_PRESENTATION = 1_048_576;
const DEFAULT_MAX_PROOF_AGE = 300;
const KEY_BINDING_TYP = ["kb+jwt"];
const ALGORITHMS: readonly JwtAlgorithm[] = [
  "ES256",
  "PS256",
  "RS256",
  "Ed25519",
];
/** Claims about the credential itself, not about the person. */
const CREDENTIAL_CLAIMS: ReadonlySet<string> = new Set([
  "iss",
  "iat",
  "nbf",
  "exp",
  "cnf",
  "vct",
  "vct#integrity",
  "aka_vcts",
  "status",
]);

function failed(cause: PresentationFailureCause): Checked & { ok: false } {
  return { ok: false, cause };
}

/** `vct`, or a more general type the issuer lists in `aka_vcts`. */
function hasType(claims: Json, accepted: string | readonly string[]): boolean {
  const also = claims["aka_vcts"];
  const types = new Set<unknown>([
    claims["vct"],
    ...(isReadonlyArray(also) ? also : []),
  ]);
  const wanted = typeof accepted === "string" ? [accepted] : accepted;
  return (
    typeof claims["vct"] === "string" && wanted.some((type) => types.has(type))
  );
}

/** RFC 9901 section 7.3: the holder signed this presentation for this request. */
async function holderBound(
  keyBinding: string,
  presented: string,
  claims: Json,
  options: PresentationOptions,
): Promise<boolean> {
  const { cnf } = claims;
  const jwk = isRecord(cnf) ? cnf["jwk"] : undefined;
  if (!isRecord(jwk) || PRIVATE_MEMBERS.some((member) => member in jwk)) {
    return false;
  }
  const kid = decodeHeader(keyBinding)?.kid;
  const verified = await joseTokenVerifier({
    // The holder has one key here, whatever `kid` it puts in its header.
    jwks: { keys: [{ ...jwk, ...compact({ kid }) }] },
    algorithms: ALGORITHMS,
  }).verify(
    keyBinding,
    compact({ typ: KEY_BINDING_TYP, clockTolerance: options.clockTolerance }),
  );
  if (!verified.ok) {
    return false;
  }
  const { iat, aud, nonce, sd_hash: hash } = verified.claims;
  const tolerance = options.clockTolerance ?? DEFAULT_CLOCK_TOLERANCE_SECONDS;
  const age = nowSeconds() - (iat ?? Number.NaN);
  return (
    age >= -tolerance &&
    age <= (options.maxProofAge ?? DEFAULT_MAX_PROOF_AGE) + tolerance &&
    aud === options.audience &&
    nonce === options.nonce &&
    hash === sdHash(presented) &&
    // Nothing here compares them with the transaction the app asked about.
    verified.claims["transaction_data_hashes"] === undefined
  );
}

async function checkCredential(
  presentation: unknown,
  requirement: CredentialRequirement,
  options: PresentationOptions,
): Promise<Checked> {
  const sdJwt =
    typeof presentation === "string" && presentation.length <= MAX_PRESENTATION
      ? splitSdJwt(presentation)
      : undefined;
  if (sdJwt === undefined) {
    return failed("malformed");
  }
  if (sdJwt.keyBinding === undefined) {
    return failed("holder-binding-invalid");
  }
  const verified = await requirement.trust.verify(
    sdJwt.jwt,
    options.clockTolerance,
  );
  if (!verified.ok) {
    return failed(verified.cause);
  }
  let claims: Json;
  try {
    claims = discloseClaims(verified.claims, sdJwt.disclosures);
  } catch {
    return failed("malformed");
  }
  if (!hasType(claims, requirement.vct)) {
    return failed("credentials-mismatch");
  }
  if (
    !(await holderBound(sdJwt.keyBinding, sdJwt.presented, claims, options))
  ) {
    return failed("holder-binding-invalid");
  }
  const { issuer } = verified;
  if (claims["status"] !== undefined) {
    const status = await requirement.trust.status(claims["status"], issuer);
    if (status !== "valid") {
      return failed(
        status === "revoked" ? "credential-revoked" : "status-unavailable",
      );
    }
  }
  const disclosed = Object.fromEntries(
    Object.entries(claims).filter(([name]) => !CREDENTIAL_CLAIMS.has(name)),
  );
  const valid =
    requirement.schema === undefined
      ? disclosed
      : validateRecord(requirement.schema, disclosed);
  return valid === undefined
    ? failed("invalid-claims")
    : {
        ok: true,
        exp: verified.claims.exp,
        entry: {
          verification: {
            trust_framework: requirement.trustFramework,
            credential: { format: "dc+sd-jwt", vct: claims["vct"], issuer },
          },
          claims: valid,
        },
      };
}

function assertOptions(options: PresentationOptions): void {
  const requirements = Object.values(options.credentials);
  if (
    options.nonce === "" ||
    options.audience === "" ||
    requirements.length === 0 ||
    requirements.some(
      ({ vct, trustFramework }) => vct.length === 0 || trustFramework === "",
    )
  ) {
    throw new TypeError(
      "PermDock: verifyPresentation needs the nonce and audience of the request, and a vct and trustFramework for each credential",
    );
  }
}

/**
 * Checks the `vp_token` of an OpenID4VP 1.0 response with SD-JWT VC
 * credentials, as HAIP 1.0 profiles them, and returns the claims in the shape
 * of `principal.assurance.verified`. The request, the response endpoint, its
 * decryption and the link to the user's session stay in your app.
 *
 * One credential that fails any check refuses the whole response. Throws only
 * for options no response could satisfy.
 */
export async function verifyPresentation(
  vpToken: unknown,
  options: PresentationOptions,
): Promise<PresentationResult> {
  assertOptions(options);
  const requirements = Object.entries(options.credentials);
  if (
    !isRecord(vpToken) ||
    Object.keys(vpToken).some((id) => !Object.hasOwn(options.credentials, id))
  ) {
    return { ok: false, cause: "credentials-mismatch" };
  }
  const results = await Promise.all(
    requirements
      .filter(
        ([id, { optional }]) => optional !== true || Object.hasOwn(vpToken, id),
      )
      .map(async ([id, requirement]) => {
        const presentations = Object.hasOwn(vpToken, id)
          ? vpToken[id]
          : undefined;
        return {
          id,
          result:
            isReadonlyArray(presentations) && presentations.length === 1
              ? await checkCredential(presentations[0], requirement, options)
              : failed("credentials-mismatch"),
        };
      }),
  );
  const entries: VerifiedClaims[] = [];
  let expiresAt: number | undefined;
  for (const { id, result } of results) {
    if (!result.ok) {
      return { ok: false, cause: result.cause, credential: id };
    }
    entries.push(result.entry);
    expiresAt =
      result.exp === undefined
        ? expiresAt
        : Math.min(result.exp, expiresAt ?? result.exp);
  }
  return compact({
    ok: true as const,
    verified: freezeDeep(entries),
    expiresAt,
  });
}
