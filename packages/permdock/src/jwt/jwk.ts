import type { MlDsaAlgorithm } from "./types.ts";

/** The members that make a JWK a private or a secret key. */
export const PRIVATE_MEMBERS: readonly string[] = [
  "d",
  "p",
  "q",
  "dp",
  "dq",
  "qi",
  "oth",
  "k",
  "priv",
];

/**
 * The algorithms a proof of possession may use: an asymmetric signature only
 * (RFC 9449 section 4.3).
 */
export const PROOF_ALGORITHMS: ReadonlySet<string> = new Set([
  "ES256",
  "PS256",
  "Ed25519",
  "EdDSA",
  "RS256",
]);

const ML_DSA: readonly string[] = [
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
] satisfies readonly MlDsaAlgorithm[];

/**
 * Whether `key` may be used with `alg` (RFC 9964 sections 3 and 4). An `AKP`
 * key works with the one `alg` it names, and ML-DSA works with an `AKP` key
 * only.
 */
export function keyFitsAlgorithm(
  key: Readonly<Record<string, unknown>>,
  alg: string,
): boolean {
  return key["kty"] === "AKP"
    ? ML_DSA.includes(alg) && key["alg"] === alg
    : !ML_DSA.includes(alg);
}
