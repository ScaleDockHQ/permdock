export { subjectFromCapability } from "./capability.ts";
export type {
  CapabilityFailureCause,
  CapabilitySubjectOptions,
} from "./capability.ts";
export { subjectFromCiOidc } from "./ci-oidc.ts";
export type {
  CiOidcPrincipal,
  CiOidcProvider,
  CiOidcSubjectOptions,
} from "./ci-oidc.ts";
export { credentialTrust } from "./credential-trust.ts";
export type {
  CredentialTrust,
  CredentialTrustOptions,
  VerifiedCredential,
} from "./credential-trust.ts";
export { delegationRequest } from "./delegation-request.ts";
export type {
  DelegationAccess,
  DelegationNeed,
  DelegationRequest,
  DelegationRequestOptions,
  ExchangedToken,
  TokenExchangeOptions,
  TokenType,
  TokenTypeName,
} from "./delegation-request.ts";
export { verifyDpopProof } from "./dpop.ts";
export type { DpopProofOptions } from "./dpop.ts";
export { memoryReplayStore } from "../ssf/replay.ts";
export type { ReplayStore } from "../ssf/types.ts";
export { verifyIdToken } from "./id-token.ts";
export type {
  IdTokenClaims,
  IdTokenFailureCause,
  VerifyIdTokenOptions,
  VerifyIdTokenResult,
} from "./id-token.ts";
export { subjectFromJwtSvid } from "./jwt-svid.ts";
export type { JwtSvidSubjectOptions } from "./jwt-svid.ts";
export { subjectFromIntrospection } from "./introspection.ts";
export { verifyPresentation } from "./presentation.ts";
export type {
  CredentialRequirement,
  PresentationFailureCause,
  PresentationOptions,
  PresentationResult,
} from "./presentation.ts";
export { joseTokenSigner } from "./signer.ts";
export { jwtSubjectResolver, subjectFromJwt } from "./subject.ts";
export { verifySubjectToken } from "./subject-token.ts";
export type {
  SubjectTokenClaims,
  SubjectTokenFailureCause,
  VerifySubjectTokenOptions,
  VerifySubjectTokenResult,
} from "./subject-token.ts";
export type {
  DiscoveryInput,
  DpopProofResult,
  IntrospectionPrincipal,
  JoseTokenSignerOptions,
  JoseTokenVerifier,
  JoseTokenVerifierOptions,
  JsonWebKeySet,
  JwtAlgorithm,
  JwtJwks,
  JwtPrincipal,
  JwtSubjectOptions,
  TokenMemoOptions,
} from "./types.ts";
export {
  subjectFromVercelOidc,
  subjectFromVercelPassport,
  VERCEL_PASSPORT_COOKIE,
  VERCEL_PASSPORT_HEADER,
} from "./vercel.ts";
export type {
  VercelOidcPrincipal,
  VercelOidcSubjectOptions,
  VercelPassportInput,
  VercelPassportPrincipal,
  VercelPassportTransport,
  VercelPassportSubjectOptions,
} from "./vercel.ts";
export { joseTokenVerifier } from "./verifier.ts";
export { subjectFromWimse } from "./wimse.ts";
export type { WimseSubjectOptions } from "./wimse.ts";
export { workloadTrust } from "./workload-trust.ts";
export type {
  VerifiedWorkload,
  WorkloadPrincipal,
  WorkloadTrust,
  WorkloadTrustOptions,
} from "./workload-trust.ts";
