import type { Pair } from "../jwt/workload-kit.ts";

import { requestUrl } from "../fakes/fetch.ts";
import { keyPair, seconds, sign } from "../jwt/workload-kit.ts";

type Json = Readonly<Record<string, unknown>>;

export type Entity = {
  readonly id: string;
  readonly pair: Pair;
  /** Merged into the claims of its Entity Configuration. */
  readonly claims?: Json;
  /** Merged into the claims of what it states about each subordinate. */
  readonly about?: Readonly<Record<string, Json>>;
  readonly header?: Json;
};

export const ENTITY_TYPE = "authzen_pdp";
export const ANCHOR = "https://anchor.example";
export const OPERATOR = "https://operator.example";
export const PDP = "https://pdp.example/tenant";
const KID = "k1";

export const PDP_METADATA = {
  policy_decision_point: PDP,
  access_evaluation_endpoint: `${PDP}/access/v1/evaluation`,
};

export const jwksOf = (pair: Pair): { readonly keys: readonly Json[] } => ({
  keys: [{ ...pair.publicJwk, kid: KID }],
});

/** The anchor, one operator below it and the PDP below that. */
export async function federation(): Promise<{
  readonly anchor: Entity;
  readonly operator: Entity;
  readonly pdp: Entity;
}> {
  const [anchor, operator, pdp] = await Promise.all([
    keyPair(),
    keyPair(),
    keyPair(),
  ]);
  return {
    anchor: { id: ANCHOR, pair: anchor },
    operator: {
      id: OPERATOR,
      pair: operator,
      claims: { authority_hints: [ANCHOR] },
    },
    pdp: {
      id: PDP,
      pair: pdp,
      claims: {
        authority_hints: [OPERATOR],
        metadata: { [ENTITY_TYPE]: PDP_METADATA },
      },
    },
  };
}

const times = (): Json => ({ iat: seconds() - 10, exp: seconds() + 600 });
const signedBy = (entity: Entity, claims: Json): Promise<string> =>
  sign(
    entity.pair,
    { kid: KID, typ: "entity-statement+jwt", ...entity.header },
    claims,
  );

/** A `fetch` that serves the statements of `entities`, and counts requests. */
export function serve(entities: readonly Entity[]): {
  readonly fetch: typeof fetch;
  readonly urls: string[];
} {
  const urls: string[] = [];
  const byId = new Map(entities.map((entity) => [entity.id, entity]));
  const answer = async (url: string): Promise<string | undefined> => {
    const [address = "", query] = url.split("?");
    const suffix = "/.well-known/openid-federation";
    if (address.endsWith(suffix)) {
      const entity = byId.get(address.slice(0, -suffix.length));
      return entity === undefined
        ? undefined
        : signedBy(entity, {
            iss: entity.id,
            sub: entity.id,
            ...times(),
            jwks: jwksOf(entity.pair),
            metadata: {
              federation_entity: {
                federation_fetch_endpoint: `${entity.id}/fetch`,
              },
            },
            ...entity.claims,
          });
    }
    const issuer = byId.get(address.replace(/\/fetch$/u, ""));
    const subject = byId.get(new URLSearchParams(query).get("sub") ?? "");
    return issuer === undefined || subject === undefined
      ? undefined
      : signedBy(issuer, {
          iss: issuer.id,
          sub: subject.id,
          ...times(),
          jwks: jwksOf(subject.pair),
          ...issuer.about?.[subject.id],
        });
  };
  return {
    urls,
    fetch: async (input) => {
      const url = requestUrl(input);
      urls.push(url);
      const token = await answer(url);
      return token === undefined
        ? Response.json({ error: "not_found" }, { status: 404 })
        : new Response(token, {
            headers: { "content-type": "application/entity-statement+jwt" },
          });
    },
  };
}
