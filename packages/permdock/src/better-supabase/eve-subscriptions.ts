import type { InstanceCache } from "../core/instance-cache.ts";
import type { PermDockOptions } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type { Policy, PolicyVocabulary } from "../core/policy-types.ts";
import type { PrincipalSource } from "../core/principal-source.ts";
import type { Principal } from "../core/subject.ts";
import type { BetterSupabaseOnError } from "./report.ts";

import { permdockFor } from "./permdock-for.ts";
import { report } from "./report.ts";

/**
 * Input passed to `SubscriptionAuthorization.canRead` by better-supabase's
 * `supabaseSubscriptions` on subscribe and on every delivery.
 */
export type EveSubscriptionReadInput = {
  readonly principalId: string;
  readonly tenant: string;
  readonly table: string;
  readonly subject?: string;
};

/**
 * Structural `SubscriptionAuthorization` contract for better-supabase's
 * `supabaseSubscriptions({ authorization })`.
 */
export type EveSubscriptionAuthorization = {
  readonly canRead: (input: EveSubscriptionReadInput) => Promise<boolean>;
};

export type EveSubscriptionAuthorizationOptions<
  V extends PolicyVocabulary = PolicyVocabulary,
> = {
  readonly policy: Policy<unknown, Principal, V>;
  /**
   * Loads the subscriber's current principal and memberships on every subscribe
   * and delivery check so revocations take effect immediately.
   */
  readonly principals: PrincipalSource;
  /**
   * Read permission required for each table name better-supabase passes to
   * `canRead`. An unmapped table is denied.
   */
  readonly tables: Readonly<Record<string, Permission>>;
  /**
   * Optional row loader for instance-scoped permissions or subject filtering.
   * Returning `null` or `undefined` denies delivery.
   */
  readonly row?: (input: EveSubscriptionReadInput) => unknown;
  /** Sources and sinks forwarded to each request-scoped PermDock instance. */
  readonly options?: Omit<
    PermDockOptions,
    "tenant" | "actor" | "delegation" | "session" | "expiresAt" | "principals"
  >;
  /**
   * Optional instance cache keyed by principal id, tenant and authorization
   * version.
   */
  readonly instances?: InstanceCache;
  /** Receives errors thrown while resolving permissions; the check still denies. */
  readonly onError?: BetterSupabaseOnError;
};

/**
 * Builds an Eve `SubscriptionAuthorization` (`{ canRead }`) for
 * better-supabase's `supabaseSubscriptions`. Resolves current permissions on
 * both subscribe and delivery in the subscription's tenant, failing closed on
 * unmapped tables, tenant mismatches, revoked memberships, missing rows or
 * thrown errors.
 */
export function eveSubscriptionAuthorization<
  V extends PolicyVocabulary = PolicyVocabulary,
>(
  options: EveSubscriptionAuthorizationOptions<V>,
): EveSubscriptionAuthorization {
  const resolve = permdockFor({
    policy: options.policy,
    options: { ...options.options, principals: options.principals },
    ...(options.instances === undefined
      ? {}
      : { instances: options.instances }),
  });

  return Object.freeze({
    async canRead(input: EveSubscriptionReadInput): Promise<boolean> {
      try {
        if (
          input.principalId === "" ||
          input.tenant === "" ||
          input.table === "" ||
          !Object.hasOwn(options.tables, input.table)
        ) {
          return false;
        }
        const permission = options.tables[input.table];
        if (permission === undefined) {
          return false;
        }
        const principal = await options.principals.principal(
          input.principalId,
          { tenant: input.tenant },
        );
        if (principal === null) {
          return false;
        }
        const pd = await resolve({ principal, context: {} }, input.tenant);
        if (options.row !== undefined) {
          const data = await options.row(input);
          if (data === null) {
            return false;
          }
          if (data !== undefined) {
            const decision = pd.decide(permission, data);
            return decision.outcome === "granted";
          }
        }
        if (permission.kind !== "collection") {
          return false;
        }
        // SAFETY: checked permission.kind === "collection" immediately above.
        const collectionPermission = permission as Permission<
          string,
          unknown,
          "collection"
        >;
        const decision = pd.decide(collectionPermission);
        return decision.outcome === "granted";
      } catch (error) {
        report(options.onError, error, {
          permission: options.tables[input.table]?.key ?? null,
          tenant: input.tenant,
        });
        return false;
      }
    },
  });
}
