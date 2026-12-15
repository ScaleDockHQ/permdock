import type { AuthEvent } from "../core/event-types.ts";
import type { TokenFailureCause } from "../core/interfaces.ts";
import type { Subject } from "../core/subject.ts";
import type { WorkloadPrincipal, WorkloadTrust } from "./workload-trust.ts";

import { compact } from "../core/compact.ts";
import { freezeDeep } from "../core/freeze.ts";
import { anonymousSubject } from "../core/subject.ts";
import { decodeHeader, normalizeTyp } from "./header.ts";

export type JwtSvidSubjectOptions = {
  readonly trust: WorkloadTrust;
  /** The value this service identifies with in `aud`; required. */
  readonly audience: string | readonly string[];
  readonly clockTolerance?: number;
  readonly onAuth?: (event: AuthEvent) => void;
  readonly requestId?: string;
};

/**
 * Resolves a SPIFFE JWT-SVID into a `workload` principal whose id is the SPIFFE
 * ID. Every failure (trust domain, signature, `aud`, `exp`, a malformed SPIFFE
 * ID) is the anonymous subject, never a throw. A JWT-SVID is a bearer token:
 * prefer `subjectFromWimse` where TLS ends before your service.
 */
export async function subjectFromJwtSvid(
  token: string | undefined | null,
  options: JwtSvidSubjectOptions,
): Promise<Subject<WorkloadPrincipal> | Subject> {
  if (token === undefined || token === null || token.length === 0) {
    return anonymousSubject();
  }
  const header = decodeHeader(token);
  const deny = (cause: TokenFailureCause): Subject => {
    options.onAuth?.(
      compact<AuthEvent>({
        reason: "invalid-token",
        cause,
        source: "jwt-svid",
        kid: header?.kid,
        alg: header?.alg,
        typ: header?.typ,
        requestId: options.requestId,
      }),
    );
    return anonymousSubject();
  };
  if (options.audience === undefined || options.audience.length === 0) {
    return deny("wrong-audience");
  }
  // JWT-SVID section 2.3: typ is optional and is JWT or JOSE when set.
  const typ = header?.typ;
  const kind = typeof typ === "string" ? normalizeTyp(typ) : typ;
  if (kind !== undefined && kind !== "jwt" && kind !== "jose") {
    return deny("wrong-token-type");
  }
  try {
    const verified = await options.trust.verify(
      token,
      "jwt-svid",
      compact({
        typ: kind === undefined ? undefined : [kind],
        audience: options.audience,
        clockTolerance: options.clockTolerance,
      }),
    );
    if (!verified.ok) {
      return deny(verified.cause);
    }
    return verified.principal.issuer.startsWith("spiffe://")
      ? freezeDeep({ principal: verified.principal, context: {} })
      : deny("invalid-claims");
  } catch {
    return deny("malformed");
  }
}
