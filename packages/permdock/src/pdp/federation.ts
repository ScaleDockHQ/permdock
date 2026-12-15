import type { JsonWebKeySet, JwtAlgorithm } from "../jwt/types.ts";

import { isReadonlyArray, isRecord } from "../core/compact.ts";
import { nowSeconds } from "../core/time.ts";
import { timeoutSignal } from "../core/timeout.ts";
import { decodeClaims, decodeHeader } from "../jwt/header.ts";
import { joseTokenVerifier } from "../jwt/verifier.ts";
import { readBodyText } from "../server/body-text.ts";
import {
  applyMetadataPolicy,
  resolveMetadataPolicy,
} from "./metadata-policy.ts";

export type FederationTrustOptions = {
  /**
   * The public keys of each Trust Anchor you accept, by its Entity Identifier.
   * Obtain them from the federation operator, never from the network at run
   * time: they are what every chain is checked against.
   */
  readonly trustAnchors: Readonly<Record<string, JsonWebKeySet>>;
  /**
   * The Entity Type Identifier your federation uses for an AuthZEN PDP. No
   * specification registers one, so there is no default.
   */
  readonly entityType: string;
  /** Milliseconds one resolution may take, over all its requests. Default 5000. */
  readonly timeout?: number;
  readonly fetch?: typeof fetch;
};

export type FederationEntity = {
  /** The metadata of `entityType`, with the policy of every superior applied. */
  readonly metadata: Readonly<Record<string, unknown>>;
  readonly trustAnchor: string;
  /** Epoch seconds: the first `exp` in the chain. */
  readonly expiresAt: number;
};

/** Trust anchors of an OpenID Federation. Create it once: it caches chains. */
export type FederationTrust = {
  /**
   * The metadata of the entity with this exact Entity Identifier, or `null`
   * when no valid chain leads from it to a Trust Anchor. Never throws.
   */
  readonly resolve: (entity: string) => Promise<FederationEntity | null>;
};

type Json = Readonly<Record<string, unknown>>;

type Statement = {
  readonly token: string;
  readonly iss: string;
  readonly sub: string;
  readonly exp: number;
  readonly keys: readonly Json[];
  readonly claims: Json;
};

type Superior = { readonly config: Statement; readonly endpoint: string };

const WELL_KNOWN = "/.well-known/openid-federation";
const TYP = ["entity-statement+jwt"];
const FEDERATION_ENTITY = "federation_entity";
const ALGORITHMS: readonly JwtAlgorithm[] = [
  "ES256",
  "PS256",
  "RS256",
  "Ed25519",
];
const DEFAULT_TIMEOUT = 5000;
const LEEWAY = 60;
/** Superiors followed above the subject, the Trust Anchor included. */
const MAX_DEPTH = 6;
/** Hints read per entity, and requests per resolution (section 18.1). */
const MAX_HINTS = 8;
const MAX_REQUESTS = 32;
const MAX_STATEMENT_BYTES = 262_144;
const MAX_ENTITIES = 100;
/** Seconds before a chain is resolved again: the only revocation there is. */
const MAX_AGE = 86_400;
/** Seconds before a failed resolution is tried again. */
const COOLDOWN = 10;

/** Claims of one kind of statement that the other must not carry (3.1). */
const CONFIGURATION_ONLY = [
  "authority_hints",
  "trust_anchor_hints",
  "trust_marks",
  "trust_mark_issuers",
  "trust_mark_owners",
];
const SUBORDINATE_ONLY = [
  "constraints",
  "metadata_policy",
  "metadata_policy_crit",
  "source_endpoint",
];

/** An `https` URL without user information, query or fragment (section 1.2). */
function isEntityId(value: unknown): value is string {
  const url = typeof value === "string" ? URL.parse(value) : null;
  return (
    url?.protocol === "https:" &&
    url.username === "" &&
    url.password === "" &&
    !/[?#]/u.test(url.href)
  );
}

function isEndpoint(value: unknown): value is string {
  const url = typeof value === "string" ? URL.parse(value) : null;
  return url?.protocol === "https:" && url.hash === "";
}

/** The keys of a JWK Set whose every key has its own `kid`. */
function keysOf(value: unknown): readonly Json[] | undefined {
  if (!isRecord(value) || !Array.isArray(value["keys"])) {
    return undefined;
  }
  const keys = value["keys"].filter(isRecord);
  const kids = new Set(
    keys.flatMap(({ kid }) =>
      typeof kid === "string" && kid !== "" ? [kid] : [],
    ),
  );
  return keys.length > 0 &&
    keys.length === value["keys"].length &&
    kids.size === keys.length
    ? keys
    : undefined;
}

/** No `null` metadata value, at either level (section 5). */
function isMetadata(value: unknown): boolean {
  return (
    value === undefined ||
    (isRecord(value) &&
      Object.values(value).every(
        (type) => isRecord(type) && !Object.values(type).includes(null),
      ))
  );
}

/**
 * Reads an Entity Statement about `sub` from `iss` (section 3.2). The signature
 * is not checked here: the caller knows which keys it must match.
 */
function parseStatement(
  token: string,
  iss: string,
  sub: string,
): Statement | undefined {
  const claims: Json | undefined = decodeClaims(token);
  if (claims?.["iss"] !== iss || claims["sub"] !== sub) {
    return undefined;
  }
  const { iat, exp } = claims;
  const keys = keysOf(claims["jwks"]);
  const now = nowSeconds();
  const foreign = iss === sub ? SUBORDINATE_ONLY : CONFIGURATION_ONLY;
  if (
    keys === undefined ||
    typeof iat !== "number" ||
    typeof exp !== "number" ||
    iat > now + LEEWAY ||
    exp <= now ||
    claims["crit"] !== undefined ||
    foreign.some((name) => claims[name] !== undefined) ||
    !isMetadata(claims["metadata"])
  ) {
    return undefined;
  }
  return { token, iss, sub, exp, keys, claims };
}

async function isSignedBy(
  statement: Statement,
  keys: readonly Json[],
): Promise<boolean> {
  const kid = decodeHeader(statement.token)?.kid;
  const key = keys.find((item) => item["kid"] === kid);
  if (kid === undefined || key === undefined) {
    return false;
  }
  const verified = await joseTokenVerifier({
    jwks: { keys: [key] },
    algorithms: ALGORITHMS,
  }).verify(statement.token, { typ: TYP });
  return verified.ok;
}

/** Letter, digit and hyphen labels, of which the last is no number. */
const HOST_NAME =
  /^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)*(?!\d+$)[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/u;

/**
 * A naming constraint as `URL` writes a host: lower case, in Punycode and
 * without the final dot (RFC 5280 section 4.2.1.10, where `.example.com` is
 * every host below it). Throws for anything else, because an exclusion that is
 * skipped leaves the entity trusted.
 */
function constraintName(value: unknown): string {
  const text = typeof value === "string" ? value : "";
  const below = text.startsWith(".") ? "." : "";
  const name = text.slice(below.length).replace(/\.$/u, "");
  const host = /[\s%/\\?#@:[\]]/u.test(name)
    ? undefined
    : URL.parse(`https://${name}`)?.hostname;
  if (host === undefined || host.length > 253 || !HOST_NAME.test(host)) {
    throw new TypeError("PermDock: a naming constraint is not a host name");
  }
  return `${below}${host}`;
}

function nameAllowed(constraints: unknown, entity: string): boolean {
  if (!isRecord(constraints)) {
    return false;
  }
  const host = new URL(entity).hostname.replace(/\.+$/u, "");
  // An address is no domain name, so a constraint on names cannot admit it.
  if (/^(?:[\d.]+|\[.*\])$/u.test(host)) {
    return false;
  }
  const { permitted, excluded } = constraints;
  // Every name is read before any is matched, so one bad name is never missed.
  const listed = (names: readonly unknown[]): boolean =>
    names
      .map(constraintName)
      .some((name) =>
        name.startsWith(".") ? host.endsWith(name) : host === name,
      );
  const admitted =
    permitted === undefined ||
    (isReadonlyArray(permitted) && listed(permitted));
  const refused =
    excluded !== undefined && (!isReadonlyArray(excluded) || listed(excluded));
  return admitted && !refused;
}

/**
 * Applies the constraints of one superior (section 6.2). `below` holds the
 * entities under it, the subject first. Returns whether it allows
 * `entityType`.
 */
function constraintsHold(
  statement: Statement,
  below: readonly string[],
  entityType: string,
): boolean {
  const { constraints } = statement.claims;
  if (constraints === undefined) {
    return true;
  }
  if (!isRecord(constraints)) {
    return false;
  }
  const {
    max_path_length: length,
    naming_constraints: names,
    allowed_entity_types: types,
  } = constraints;
  const intermediates = below.length - 1;
  return (
    (length === undefined ||
      (typeof length === "number" &&
        Number.isInteger(length) &&
        length >= intermediates)) &&
    (names === undefined || below.every((id) => nameAllowed(names, id))) &&
    (types === undefined ||
      (Array.isArray(types) && types.includes(entityType)))
  );
}

function metadataFor(statement: Statement, type: string): Json | undefined {
  const { metadata } = statement.claims;
  const value =
    isRecord(metadata) && Object.hasOwn(metadata, type)
      ? metadata[type]
      : undefined;
  return isRecord(value) ? value : undefined;
}

/**
 * Trust in a PDP through an OpenID Federation 1.1 instead of through its
 * address: pass it to `remotePdp` as `trust`.
 */
export function federationTrust(
  options: FederationTrustOptions,
): FederationTrust {
  const { entityType } = options;
  const anchors = new Map<string, readonly Json[]>();
  for (const [id, jwks] of Object.entries(options.trustAnchors)) {
    const keys = keysOf(jwks);
    if (!isEntityId(id) || keys === undefined) {
      throw new TypeError(
        `PermDock: trust anchor '${id}' needs an https Entity Identifier and keys that each have a kid`,
      );
    }
    anchors.set(id, keys);
  }
  if (anchors.size === 0) {
    throw new TypeError("PermDock: federationTrust needs a trust anchor");
  }
  if (entityType === "" || entityType === FEDERATION_ENTITY) {
    throw new TypeError(
      "PermDock: entityType is the Entity Type Identifier your federation gives a PDP",
    );
  }
  const load = options.fetch ?? globalThis.fetch.bind(globalThis);

  /** The entity `chain` starts with, once `chain` reaches a Trust Anchor. */
  function evaluate(
    chain: readonly Statement[],
    anchor: Statement,
  ): FederationEntity | null {
    const [subject, ...statements] = chain;
    const own =
      subject === undefined ? undefined : metadataFor(subject, entityType);
    if (subject === undefined || own === undefined) {
      return null;
    }
    const ids = chain.map((statement) => statement.iss);
    const allowed = statements.every((statement, index) =>
      constraintsHold(statement, ids.slice(0, index + 1), entityType),
    );
    if (!allowed) {
      return null;
    }
    const [superior] = statements;
    const given =
      superior === undefined ? undefined : metadataFor(superior, entityType);
    return {
      metadata: applyMetadataPolicy(
        resolveMetadataPolicy(
          statements.map((statement) => statement.claims).toReversed(),
        ),
        entityType,
        { ...own, ...given },
      ),
      trustAnchor: anchor.iss,
      expiresAt: Math.min(anchor.exp, ...chain.map(({ exp }) => exp)),
    };
  }

  async function resolveChain(
    entity: string,
  ): Promise<FederationEntity | null> {
    const signal = timeoutSignal(options.timeout ?? DEFAULT_TIMEOUT);
    let requests = 0;

    async function read(url: string): Promise<string | undefined> {
      requests += 1;
      if (requests > MAX_REQUESTS) {
        return undefined;
      }
      try {
        const response = await load(url, {
          headers: { accept: "application/entity-statement+jwt" },
          redirect: "manual",
          signal,
        });
        if (response.status !== 200) {
          return undefined;
        }
        const body = await readBodyText(response, MAX_STATEMENT_BYTES);
        return body.ok ? body.text.trim() : undefined;
      } catch {
        return undefined;
      }
    }

    async function configurationOf(id: string): Promise<Statement | undefined> {
      const token = await read(`${id.replace(/\/$/u, "")}${WELL_KNOWN}`);
      const statement =
        token === undefined ? undefined : parseStatement(token, id, id);
      return statement !== undefined &&
        (await isSignedBy(statement, anchors.get(id) ?? statement.keys))
        ? statement
        : undefined;
    }

    // Each configuration is read once per resolution (section 10.1).
    const superiors = new Map<string, Promise<Superior | undefined>>();
    const superiorOf = (id: string): Promise<Superior | undefined> => {
      const known =
        superiors.get(id) ??
        configurationOf(id).then((config) => {
          const endpoint =
            config &&
            metadataFor(config, FEDERATION_ENTITY)?.[
              "federation_fetch_endpoint"
            ];
          return config !== undefined && isEndpoint(endpoint)
            ? { config, endpoint }
            : undefined;
        });
      superiors.set(id, known);
      return known;
    };

    /** The statement `superior` makes about `entity`, with its current keys. */
    async function statementAbout(
      { config, endpoint }: Superior,
      id: string,
    ): Promise<Statement | undefined> {
      const url = new URL(endpoint);
      url.searchParams.set("sub", id);
      const token = await read(url.href);
      const statement =
        token === undefined ? undefined : parseStatement(token, config.iss, id);
      return statement !== undefined &&
        (await isSignedBy(statement, config.keys))
        ? statement
        : undefined;
    }

    /**
     * Follows the hints of `config` upwards. `chain` holds the subject's
     * configuration and the statements above it, each signed by a key the next
     * one lists (section 10.2).
     */
    async function climb(
      config: Statement,
      chain: readonly Statement[],
    ): Promise<FederationEntity | null> {
      const { authority_hints: hints } = config.claims;
      const last = chain.at(-1);
      if (!Array.isArray(hints) || last === undefined) {
        return null;
      }
      const visited = new Set(chain.map((statement) => statement.iss));
      const candidates = hints
        .filter(isEntityId)
        .filter((id) => !visited.has(id))
        .toSorted((a, b) => Number(anchors.has(b)) - Number(anchors.has(a)))
        .slice(0, MAX_HINTS);
      for (const id of candidates) {
        if (chain.length >= MAX_DEPTH && !anchors.has(id)) {
          continue;
        }
        // oxlint-disable-next-line no-await-in-loop -- a later hint is tried only when this one leads nowhere
        const found = await through(id, config, chain, last);
        if (found !== null) {
          return found;
        }
      }
      return null;
    }

    async function through(
      id: string,
      config: Statement,
      chain: readonly Statement[],
      last: Statement,
    ): Promise<FederationEntity | null> {
      const superior = await superiorOf(id);
      const statement =
        superior && (await statementAbout(superior, config.sub));
      if (
        superior === undefined ||
        statement === undefined ||
        !(await isSignedBy(last, statement.keys))
      ) {
        return null;
      }
      const next = [...chain, statement];
      if (!anchors.has(id)) {
        return climb(superior.config, next);
      }
      try {
        return evaluate(next, superior.config);
      } catch {
        return null;
      }
    }

    const subject = await configurationOf(entity);
    if (subject === undefined) {
      return null;
    }
    return anchors.has(entity)
      ? evaluate([subject], subject)
      : climb(subject, [subject]);
  }

  type Entry = {
    readonly until: number;
    readonly entity: FederationEntity | null;
  };
  const resolved = new Map<string, Entry>();
  const pending = new Map<string, Promise<FederationEntity | null>>();

  async function refresh(entity: string): Promise<FederationEntity | null> {
    let found: FederationEntity | null = null;
    try {
      found = await resolveChain(entity);
    } catch {
      // A configuration that cannot be read leaves the entity untrusted.
    }
    const now = nowSeconds();
    resolved.delete(entity);
    resolved.set(entity, {
      entity: found,
      until:
        found === null
          ? now + COOLDOWN
          : Math.min(found.expiresAt, now + MAX_AGE),
    });
    const [oldest] = resolved.keys();
    if (resolved.size > MAX_ENTITIES && oldest !== undefined) {
      resolved.delete(oldest);
    }
    return found;
  }

  return Object.freeze({
    resolve(entity: string): Promise<FederationEntity | null> {
      if (!isEntityId(entity)) {
        return Promise.resolve(null);
      }
      const known = resolved.get(entity);
      if (known !== undefined && known.until > nowSeconds()) {
        return Promise.resolve(known.entity);
      }
      const running =
        pending.get(entity) ??
        refresh(entity).finally(() => {
          pending.delete(entity);
        });
      pending.set(entity, running);
      return running;
    },
  });
}
