import type { Decision, Denial, DenialReason } from "../core/decision.ts";
import type { DecisionProvider } from "../core/interfaces.ts";
import type { Permission } from "../core/permission-types.ts";
import type { Subject } from "../core/subject.ts";
import type { RemotePdpOptions } from "./types.ts";

import { compact, isRecord } from "../core/compact.ts";
import { listPermissions } from "../core/permission-registry.ts";
import { toWireDelegation } from "../core/wire-delegation.ts";
import {
  DEFAULT_TIMEOUT_MS,
  cacheKey,
  denied,
  granted,
  joinUrl,
  postJson,
  resourceIdOf,
  ttlCache,
  ttlMs,
} from "./shared.ts";

const WELL_KNOWN = "/.well-known/authzen-configuration";
const DEFAULT_EVALUATION = "/access/v1/evaluation";
const MAX_SEARCH_PAGES = 100;

function delegatedKeys(
  listed: RemotePdpOptions["permissions"],
): ReadonlySet<string> | null {
  if (listed === undefined) {
    return null;
  }
  const keys = new Set<string>();
  for (const item of listed) {
    for (const leaf of listPermissions(item)) {
      keys.add(leaf.key);
    }
  }
  return keys;
}

type Discovery = {
  readonly evaluation: string;
  readonly searchResource?: string;
};

const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  "localhost",
  "127.0.0.1",
  "[::1]",
]);

/** `https`, or plain `http` on the machine itself for local development. */
function isSecure(url: URL): boolean {
  return (
    url.protocol === "https:" ||
    (url.protocol === "http:" &&
      (LOOPBACK_HOSTS.has(url.hostname) || url.hostname.endsWith(".localhost")))
  );
}

/** The PDP identifier AuthZEN discovery starts from: no query, no fragment. */
function pdpIdentifier(url: string): URL {
  const parsed = URL.parse(url);
  if (
    parsed === null ||
    !isSecure(parsed) ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    throw new TypeError(
      "PermDock: remotePdp needs an https url without query or fragment to discover the PDP; pass endpoints.evaluation to skip discovery",
    );
  }
  return parsed;
}

/**
 * Where a PDP's metadata is read: the well-known path between the host and the
 * identifier's own path (AuthZEN 1.0 section 9.2), then, when that is a 404,
 * after the path, where PermDock Cloud serves an environment's. Either document
 * must name the same PDP.
 */
function metadataUrls(pdp: URL): readonly string[] {
  const path = pdp.pathname === "/" ? "" : pdp.pathname;
  const inserted = `${pdp.origin}${WELL_KNOWN}${path}`;
  return path === "" ? [inserted] : [inserted, joinUrl(pdp.href, WELL_KNOWN)];
}

/**
 * The endpoints of a metadata document, or `null` for one that must not be
 * used: another PDP's document (AuthZEN 1.0 section 9.2.3), or an endpoint on
 * an origin the app did not allow. Evaluations carry the subject's memberships,
 * so a mixed-up document must not choose where they go.
 */
function parseDiscovery(
  pdp: URL,
  origins: ReadonlySet<string>,
  body: unknown,
): Discovery | null {
  if (!isRecord(body)) {
    return null;
  }
  const named = body["policy_decision_point"];
  if (typeof named !== "string" || URL.parse(named)?.href !== pdp.href) {
    return null;
  }
  const evaluation =
    body["access_evaluation_endpoint"] ?? joinUrl(pdp.href, DEFAULT_EVALUATION);
  const search = body["search_resource_endpoint"];
  const allowed = (endpoint: unknown): endpoint is string => {
    const parsed = typeof endpoint === "string" ? URL.parse(endpoint) : null;
    return parsed !== null && isSecure(parsed) && origins.has(parsed.origin);
  };
  if (!allowed(evaluation) || (search !== undefined && !allowed(search))) {
    return null;
  }
  return compact<Discovery>({ evaluation, searchResource: search });
}

function mapEvaluationBody(
  permission: Permission,
  data: unknown,
  subject: Subject,
  mapping: RemotePdpOptions["mapping"],
): Record<string, unknown> {
  // SAFETY: data was checked to be a non-null object; the id stays unknown.
  const defaultId =
    data !== null && typeof data === "object"
      ? (data as Record<string, unknown>)["id"]
      : undefined;
  const mappedSubject =
    mapping?.subject?.(subject) ??
    compact({
      type: "user",
      id: subject.principal?.id,
      properties: compact({
        orgId: subject.principal?.tenant,
        roles: subject.principal?.roles,
        memberships: subject.principal?.memberships?.map((membership) =>
          compact({
            scope: membership.scope,
            id: membership.id,
            within: membership.within,
            roles: membership.roles,
          }),
        ),
        actor: subject.actor,
      }),
    });
  const mappedResource =
    mapping?.resource?.(permission, data) ??
    compact({
      type: permission.resource,
      id:
        typeof defaultId === "string" || typeof defaultId === "number"
          ? String(defaultId)
          : resourceIdOf(data),
      properties: data,
    });
  const mappedAction = mapping?.action?.(permission) ?? {
    name: permission.action,
  };
  return {
    subject: mappedSubject,
    action: mappedAction,
    resource: mappedResource,
    context: compact({
      tenant: subject.principal?.tenant,
      actor: subject.actor,
      delegation: toWireDelegation(subject.delegation),
    }),
  };
}

function parseRemoteDecision(
  body: unknown,
  permission: Permission,
  subject: Subject,
  data: unknown,
): Decision {
  if (!isRecord(body) || typeof body["decision"] !== "boolean") {
    return denied("pdp-invalid-response");
  }
  if (body["decision"]) {
    return granted("pdp", permission, subject, data);
  }
  const context =
    isRecord(body["context"]) && isRecord(body["context"]["permdock"])
      ? body["context"]["permdock"]
      : {};
  if (context["outcome"] === "approval-required") {
    const token = context["token"];
    if (typeof token !== "string" || token === "") {
      // A token is what binds the approval to this subject and call; one
      // the remote left out would be shared by every caller.
      return denied("pdp-invalid-response");
    }
    return {
      outcome: "approval-required",
      grant: {
        role: "pdp",
        permission: permission.key,
        provider: "pdp",
        approval: "human",
      },
      reason: "human",
      token,
    };
  }
  if (Array.isArray(context["denials"])) {
    const denials: Denial[] = context["denials"].flatMap((item) => {
      if (!isRecord(item) || typeof item["reason"] !== "string") {
        return [];
      }
      // SAFETY: a string reason from the remote PDP inside a denial; the outcome stays denied.
      return [
        compact<Denial>({
          role: typeof item["role"] === "string" ? item["role"] : null,
          reason: item["reason"] as DenialReason,
          detail: item["detail"],
        }),
      ];
    });
    if (denials.length > 0) {
      return { outcome: "denied", denials, alternatives: [] };
    }
  }
  return denied("pdp-denied");
}

function mapSearchBody(
  permission: Permission,
  subject: Subject,
  mapping: RemotePdpOptions["mapping"],
): Record<string, unknown> {
  const body = mapEvaluationBody(permission, undefined, subject, mapping);
  const resource = isRecord(body["resource"]) ? body["resource"] : {};
  return {
    ...body,
    resource: { type: resource["type"] ?? permission.resource },
  };
}

function searchIds(body: unknown, type: unknown): string[] | null {
  if (!isRecord(body) || !Array.isArray(body["results"])) {
    return null;
  }
  const ids: string[] = [];
  for (const entity of body["results"]) {
    if (
      !isRecord(entity) ||
      entity["type"] !== type ||
      typeof entity["id"] !== "string"
    ) {
      return null;
    }
    ids.push(entity["id"]);
  }
  return ids;
}

function nextToken(body: unknown): string | undefined {
  if (!isRecord(body) || !isRecord(body["page"])) {
    return undefined;
  }
  const token = body["page"]["next_token"];
  return typeof token === "string" && token !== "" ? token : undefined;
}

/**
 * A `DecisionProvider` over a remote AuthZEN 1.0 PDP. Without
 * `endpoints.evaluation` the endpoints come from the PDP's metadata, which must
 * name `url` as its `policy_decision_point`; a document that names another PDP,
 * or an endpoint outside `url`'s origin and `endpointOrigins`, denies every
 * check with `pdp-unavailable`. Throws a `TypeError` for a `url` that cannot be
 * discovered safely: not `https` (loopback hosts may use `http`), or with a
 * query or fragment.
 */
export function remotePdp(options: RemotePdpOptions): DecisionProvider {
  const keys = delegatedKeys(options.permissions);
  const timeout = options.timeout ?? DEFAULT_TIMEOUT_MS;
  const decisions = ttlCache<Decision>(ttlMs(options.cache));
  const lists = ttlCache<readonly string[]>(ttlMs(options.cache));
  const fetcher = options.fetch ?? fetch;
  const post = { auth: options.auth, timeout };
  let discovery: Discovery | null =
    options.endpoints?.evaluation === undefined
      ? null
      : compact<Discovery>({
          evaluation: options.endpoints.evaluation,
          searchResource: options.endpoints.searchResource,
        });
  const pdp = discovery === null ? pdpIdentifier(options.url) : null;
  if (pdp === null && options.trust !== undefined) {
    throw new TypeError(
      "PermDock: trust has no effect with endpoints.evaluation; leave endpoints out so the PDP is found through its trust chain",
    );
  }
  const origins: ReadonlySet<string> = new Set([
    ...(pdp === null ? [] : [pdp.origin]),
    ...(options.endpointOrigins ?? []),
  ]);

  async function fetchMetadata(
    urls: readonly string[],
    signal: AbortSignal,
  ): Promise<Response | null> {
    const [url, ...rest] = urls;
    if (url === undefined) {
      return null;
    }
    const response = await fetcher(url, { signal });
    if (response.status === 404) {
      return fetchMetadata(rest, signal);
    }
    return response.status === 200 ? response : null;
  }

  async function discover(): Promise<Discovery | null> {
    if (discovery !== null || pdp === null) {
      return discovery;
    }
    try {
      if (options.trust !== undefined) {
        // `trust` keeps the chain until it expires, so nothing is kept here.
        const entity = await options.trust.resolve(options.url);
        return entity === null
          ? null
          : parseDiscovery(pdp, origins, entity.metadata);
      }
      const response = await fetchMetadata(
        metadataUrls(pdp),
        AbortSignal.timeout(timeout),
      );
      if (response === null) {
        return null;
      }
      const parsed = parseDiscovery(pdp, origins, await response.json());
      if (parsed === null) {
        return null;
      }
      discovery = parsed;
      return parsed;
    } catch {
      return null;
    }
  }

  async function readJson(
    url: string,
    body: unknown,
  ): Promise<
    { readonly ok: true; readonly body: unknown } | { readonly ok: false }
  > {
    const posted = await postJson(fetcher, url, body, post);
    if (!posted.ok) {
      return posted;
    }
    try {
      return { ok: true, body: await posted.response.json() };
    } catch {
      return { ok: false };
    }
  }

  return {
    name: "pdp",
    handles(permission: Permission): boolean {
      return keys === null || keys.has(permission.key);
    },
    async decide(request): Promise<Decision> {
      if (request.subject.principal === null) {
        return denied("anonymous");
      }
      let body: Record<string, unknown>;
      try {
        body = mapEvaluationBody(
          request.permission,
          request.data,
          request.subject,
          options.mapping,
        );
      } catch {
        return denied("pdp-invalid-response");
      }
      const key = cacheKey(request.subject, request.permission, body);
      const hit = decisions.get(key);
      if (hit !== undefined) {
        return hit;
      }
      const endpoints = await discover();
      if (endpoints === null) {
        return denied("pdp-unavailable");
      }
      const posted = await readJson(endpoints.evaluation, body);
      if (!posted.ok) {
        return denied("pdp-unavailable");
      }
      const decision = parseRemoteDecision(
        posted.body,
        request.permission,
        request.subject,
        request.data,
      );
      const cacheable =
        decision.outcome === "granted" ||
        decision.outcome === "approval-required" ||
        (decision.outcome === "denied" &&
          decision.denials[0]?.reason === "pdp-denied");
      if (cacheable) {
        decisions.set(key, decision);
      }
      return decision;
    },
    async permitted(request): Promise<readonly string[] | null | undefined> {
      if (request.subject.principal === null) {
        return [];
      }
      const endpoints = await discover();
      if (endpoints === null) {
        return null;
      }
      if (endpoints.searchResource === undefined) {
        return undefined;
      }
      let body: Record<string, unknown>;
      try {
        body = mapSearchBody(
          request.permission,
          request.subject,
          options.mapping,
        );
      } catch {
        return null;
      }
      const key = cacheKey(request.subject, request.permission, body);
      const hit = lists.get(key);
      if (hit !== undefined) {
        return hit;
      }
      const type = isRecord(body["resource"])
        ? body["resource"]["type"]
        : undefined;
      const url = endpoints.searchResource;
      const collect = async (
        token: string | undefined,
        page: number,
        ids: readonly string[],
      ): Promise<readonly string[] | null> => {
        if (page >= MAX_SEARCH_PAGES) {
          return null;
        }
        const posted = await readJson(
          url,
          token === undefined ? body : { ...body, page: { token } },
        );
        const found = posted.ok ? searchIds(posted.body, type) : null;
        if (!posted.ok || found === null) {
          return null;
        }
        const next = nextToken(posted.body);
        return next === undefined
          ? [...ids, ...found]
          : collect(next, page + 1, [...ids, ...found]);
      };
      const ids = await collect(undefined, 0, []);
      if (ids === null) {
        return null;
      }
      const frozen = Object.freeze([...ids]);
      lists.set(key, frozen);
      return frozen;
    },
  };
}
