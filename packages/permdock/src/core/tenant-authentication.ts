import type { Denial } from "./decision.ts";
import type { AuthEvent } from "./event-types.ts";
import type { SettingsSource, TenantAuthentication } from "./interfaces.ts";
import type { Scope } from "./scopes.ts";
import type { Principal, Subject } from "./subject.ts";

import { isRecord } from "./compact.ts";
import { assurance } from "./grantee.ts";
import { tenantOf } from "./scopes.ts";

/**
 * The authentication rule of each tenant a subject belongs to, loaded with the
 * instance. A tenant maps to `'unavailable'` when its source threw or its rule
 * is unreadable, which denies every decision in it.
 */
export type TenantAuthenticationRules = ReadonlyMap<
  string,
  TenantAuthentication | "unavailable"
>;

const UNAVAILABLE = "tenant authentication settings are unavailable";

function isTextList(value: unknown): value is readonly string[] {
  return (
    Array.isArray(value) &&
    value.every((item) => typeof item === "string" && item !== "")
  );
}

function validAssurance(value: unknown): boolean {
  if (!isRecord(value)) {
    return false;
  }
  const { aal, amr, maxAge } = value;
  return (
    (aal === undefined || aal === "aal2") &&
    (amr === undefined || isTextList(amr)) &&
    (maxAge === undefined ||
      (typeof maxAge === "number" && Number.isFinite(maxAge) && maxAge > 0))
  );
}

/** A rule as the type declares it; anything else reads as unavailable. */
function readable(value: unknown): value is TenantAuthentication {
  if (!isRecord(value)) {
    return false;
  }
  const { assurance: asked, sso } = value;
  if (asked !== undefined && !validAssurance(asked)) {
    return false;
  }
  return (
    sso === undefined ||
    (isRecord(sso) && isTextList(sso["issuers"]) && sso["issuers"].length > 0)
  );
}

function ruleOf(
  settings: unknown,
  source: SettingsSource,
  auth: AuthEvent[],
): TenantAuthentication | "unavailable" | undefined {
  if (settings === undefined || settings === null) {
    return undefined;
  }
  const rule = isRecord(settings) ? settings["authentication"] : undefined;
  if (rule === undefined) {
    return undefined;
  }
  if (!readable(rule)) {
    auth.push({
      reason: "schema",
      source: "settings",
      ...(source.name === undefined ? {} : { name: source.name }),
      cause: "authentication is not a TenantAuthentication",
    });
    return "unavailable";
  }
  return rule;
}

function collect(
  entries: readonly (readonly [
    string,
    TenantAuthentication | "unavailable" | undefined,
  ])[],
): TenantAuthenticationRules {
  const rules = new Map<string, TenantAuthentication | "unavailable">();
  for (const [tenant, rule] of entries) {
    if (rule !== undefined) {
      rules.set(tenant, rule);
    }
  }
  return rules;
}

/**
 * Reads `authentication` for each tenant, synchronously when the source answers
 * so. A throw or a rejection marks the tenant `'unavailable'` and queues an
 * `AuthEvent`; it never leaves a tenant unchecked.
 */
export function loadTenantAuthentication(
  source: SettingsSource | undefined,
  tenants: readonly string[],
  auth: AuthEvent[],
): TenantAuthenticationRules | Promise<TenantAuthenticationRules> | undefined {
  if (source === undefined || tenants.length === 0) {
    return undefined;
  }
  const failed = (cause: unknown): "unavailable" => {
    auth.push({
      reason: "source-threw",
      source: "settings",
      ...(source.name === undefined ? {} : { name: source.name }),
      cause: cause instanceof Error ? cause.message : "threw",
    });
    return "unavailable";
  };
  const read = (
    tenant: string,
  ):
    | TenantAuthentication
    | "unavailable"
    | undefined
    | Promise<TenantAuthentication | "unavailable" | undefined> => {
    try {
      const answer = source.settingsFor(tenant);
      if (answer instanceof Promise) {
        return answer.then(
          (settings) => ruleOf(settings, source, auth),
          failed,
        );
      }
      return ruleOf(answer, source, auth);
    } catch (error) {
      return failed(error);
    }
  };
  const answers = tenants.map((tenant) => [tenant, read(tenant)] as const);
  if (answers.some(([, answer]) => answer instanceof Promise)) {
    return Promise.all(
      answers.map(async ([tenant, answer]) => [tenant, await answer] as const),
    ).then(collect);
  }
  return collect(
    answers.map(
      ([tenant, answer]) =>
        // SAFETY: no answer is a Promise in this branch.
        [
          tenant,
          answer as TenantAuthentication | "unavailable" | undefined,
        ] as const,
    ),
  );
}

/** Whether `principal` is a person the rule is written for. */
function isPerson(principal: Principal): boolean {
  return principal.kind === undefined || principal.kind === "user";
}

/**
 * The denial a tenant's rule gives `principal`, or `undefined` when they meet
 * it. Services, workloads, links, feeds and contacts are not signed-in members
 * and are left to their own rules. The `to` of an assurance failure is the
 * `assurance()` grantee the member must satisfy, which `stepUpOf` turns into
 * `acr_values` and `max_age`.
 */
export function tenantAuthenticationDenial(
  rule: TenantAuthentication | "unavailable",
  principal: Principal | null,
  now: number,
): Denial | undefined {
  if (principal === null) {
    return undefined;
  }
  if (rule === "unavailable") {
    return { role: null, reason: "no-grant", detail: UNAVAILABLE };
  }
  if (!isPerson(principal)) {
    return undefined;
  }
  const asked = rule.assurance;
  if (asked !== undefined) {
    const held = principal.assurance;
    const acr = asked.aal === undefined || held?.acr === asked.aal;
    const amr =
      asked.amr === undefined ||
      asked.amr.every((method) => (held?.amr ?? []).includes(method));
    const fresh =
      asked.maxAge === undefined ||
      (held?.authTime !== undefined && now - held.authTime <= asked.maxAge);
    if (!acr || !amr || !fresh) {
      return {
        role: null,
        reason: "insufficient-user-authentication",
        to: assurance({
          ...(asked.aal === undefined ? {} : { acr: asked.aal }),
          ...(asked.amr === undefined ? {} : { amr: asked.amr }),
          ...(asked.maxAge === undefined ? {} : { maxAge: asked.maxAge }),
        }),
      };
    }
  }
  if (
    rule.sso !== undefined &&
    (principal.issuer === undefined ||
      !rule.sso.issuers.includes(principal.issuer))
  ) {
    return {
      role: null,
      reason: "insufficient-user-authentication",
      detail: { sso: { issuers: rule.sso.issuers } },
    };
  }
  return undefined;
}

/**
 * `subject` without the memberships of every tenant whose rule it does not
 * meet, so a snapshot carries no grants there, as `can` grants none. Returns
 * `subject` itself when nothing is gated.
 */
export function ungatedSubject(
  subject: Subject,
  rules: TenantAuthenticationRules | undefined,
  scopes: readonly Scope[],
  clock: () => number,
): Subject {
  const principal = subject.principal;
  if (rules === undefined || rules.size === 0 || principal === null) {
    return subject;
  }
  // Read the clock only when a rule needs it: a prerendered client component
  // may not read `Date.now()`.
  const now = clock();
  const refused = new Set<string>();
  for (const [tenant, rule] of rules) {
    if (tenantAuthenticationDenial(rule, principal, now) !== undefined) {
      refused.add(tenant);
    }
  }
  if (refused.size === 0) {
    return subject;
  }
  return {
    ...subject,
    principal: {
      ...principal,
      memberships: (principal.memberships ?? []).filter((membership) => {
        const tenant = tenantOf(membership, scopes);
        return tenant === undefined || !refused.has(tenant);
      }),
    },
  };
}
