import type { CustomRoleContext, CustomRoleSource } from "./interfaces.ts";
import type { Policy } from "./policy-types.ts";
import type { CustomRole } from "./subject.ts";

import { declaredRoleNames } from "./policy.ts";
import { onlyOfTenants } from "./role-loading.ts";
import { isThenable } from "./thenable.ts";

/**
 * Reads custom roles from the application's store, as `customRoleSource` takes
 * them. Each read gets the source's `context`, so a reader that reads through
 * another `CustomRoleSource` can pass it on with its `memo`.
 */
export type CustomRoleReader = {
  /**
   * Every custom role of `tenant`, whether or not anyone in the request holds
   * it.
   */
  rolesFor: (
    tenant: string,
    context?: CustomRoleContext,
  ) => CustomRole[] | Promise<CustomRole[]>;
  /**
   * Every custom role of each of `tenants` in one read. With it, an instance
   * for a subject of two or more tenants makes this one read.
   */
  rolesForMany?: (
    tenants: readonly string[],
    context?: CustomRoleContext,
  ) => CustomRole[] | Promise<CustomRole[]>;
  assignable?: (tenant: string) => string[] | Promise<string[]>;
  /** Platform custom roles (`scope: 'global'`). */
  globalRoles?: (
    context?: CustomRoleContext,
  ) => CustomRole[] | Promise<CustomRole[]>;
  /** Shared custom roles (`shared: true`), the same for every tenant. */
  sharedRoles?: (
    context?: CustomRoleContext,
  ) => CustomRole[] | Promise<CustomRole[]>;
};

export type CustomRoleSourceOptions =
  | {
      /**
       * `'all'` (default): read every custom role of each tenant, so
       * `assignableRoles` and `decideRoleChange` see them all.
       */
      readonly read?: "all";
    }
  | {
      /**
       * `'held'`: skip a tenant's read, and the platform read, when every role
       * the subject holds there is declared in `policy`. For requests that
       * never manage roles.
       */
      readonly read: "held";
      readonly policy: Policy;
    };

function ofTenant(tenant: string, roles: unknown): CustomRole[] {
  return Array.isArray(roles)
    ? roles.filter(
        (role: unknown): role is CustomRole =>
          role !== null &&
          typeof role === "object" &&
          Reflect.get(role, "tenant") === tenant,
      )
    : [];
}

/**
 * A `CustomRoleSource` over a reader that returns every custom role of a
 * tenant. It keeps only the roles of the requested tenant. With `read: 'held'`
 * it skips a tenant's read, and `globalRoles` and `sharedRoles`, when the
 * subject holds only declared roles there; a `rolesForMany` read is skipped
 * when that holds in every tenant asked for.
 */
export function customRoleSource(
  reader: CustomRoleReader,
  options: CustomRoleSourceOptions = {},
): CustomRoleSource {
  const declared =
    options.read === "held" ? declaredRoleNames(options.policy) : undefined;
  const source: CustomRoleSource = {
    rolesFor(tenant, context) {
      if (
        declared !== undefined &&
        context?.held.every((name) => declared.has(name)) === true
      ) {
        return [];
      }
      const roles = reader.rolesFor(tenant, context);
      return isThenable(roles)
        ? roles.then((list) => ofTenant(tenant, list))
        : ofTenant(tenant, roles);
    },
  };
  return Object.freeze({
    ...source,
    ...(reader.rolesForMany === undefined
      ? {}
      : {
          rolesForMany: (
            tenants: readonly string[],
            context?: CustomRoleContext,
          ): CustomRole[] | Promise<CustomRole[]> => {
            if (
              declared !== undefined &&
              context?.held.every((name) => declared.has(name)) === true
            ) {
              return [];
            }
            const roles = reader.rolesForMany?.(tenants, context) ?? [];
            const asked = new Set(tenants);
            return isThenable(roles)
              ? roles.then((list) => onlyOfTenants(asked, list))
              : onlyOfTenants(asked, roles);
          },
        }),
    ...(reader.assignable === undefined
      ? {}
      : { assignable: (tenant: string) => reader.assignable?.(tenant) ?? [] }),
    ...(reader.globalRoles === undefined
      ? {}
      : {
          globalRoles: (context?: CustomRoleContext) =>
            declared !== undefined &&
            context?.held.every((name) => declared.has(name)) === true
              ? []
              : (reader.globalRoles?.(context) ?? []),
        }),
    ...(reader.sharedRoles === undefined
      ? {}
      : {
          sharedRoles: (context?: CustomRoleContext) =>
            declared !== undefined &&
            context?.held.every((name) => declared.has(name)) === true
              ? []
              : (reader.sharedRoles?.(context) ?? []),
        }),
  });
}
