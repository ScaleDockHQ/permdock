import type { CustomRoleNames, ExpandedRoleNames } from "./custom-roles.ts";
import type { AuthEvent } from "./event-types.ts";
import type {
  CustomRoleSource,
  CustomRoleSourceFactory,
  SourceMemo,
} from "./interfaces.ts";
import type { CustomRole, Subject } from "./subject.ts";

import { compact } from "./compact.ts";
import { isCustomRoleName, isKnownCustomRole } from "./custom-roles.ts";
import { sourceName } from "./source-name.ts";
import { isThenable } from "./thenable.ts";

function isGlobalRole(value: unknown): value is CustomRole {
  return (
    value !== null &&
    typeof value === "object" &&
    Reflect.get(value, "scope") === "global"
  );
}

function onlyGlobal(roles: unknown): CustomRole[] {
  return Array.isArray(roles) ? roles.filter(isGlobalRole) : [];
}

function isSharedRole(value: unknown): value is CustomRole {
  return (
    value !== null &&
    typeof value === "object" &&
    Reflect.get(value, "shared") === true
  );
}

function onlyShared(roles: unknown): CustomRole[] {
  return Array.isArray(roles) ? roles.filter(isSharedRole) : [];
}

/** The roles of `roles` that belong to one of `tenants`; junk is dropped. */
export function onlyOfTenants(
  tenants: ReadonlySet<string>,
  roles: unknown,
): CustomRole[] {
  return Array.isArray(roles)
    ? roles.filter((role: unknown): role is CustomRole => {
        if (role === null || typeof role !== "object") {
          return false;
        }
        const tenant: unknown = Reflect.get(role, "tenant");
        return typeof tenant === "string" && tenants.has(tenant);
      })
    : [];
}

/**
 * The `customRoles` option as a source: a factory is called with the resolved
 * subject, and a throw reads none.
 */
export function roleSourceFor(
  option: CustomRoleSource | CustomRoleSourceFactory | undefined,
  subject: Subject,
  auth: AuthEvent[],
): CustomRoleSource | undefined {
  if (typeof option !== "function") {
    return option;
  }
  try {
    return option(subject);
  } catch {
    auth.push({ reason: "source-threw", source: "customRoles" });
    return undefined;
  }
}

export function customRolesFor(
  source: CustomRoleSource | undefined,
  tenants: readonly string[],
  auth: AuthEvent[],
  globalHeld: readonly string[] | undefined,
  heldIn: (owners: readonly string[]) => readonly string[],
  memo?: SourceMemo,
): CustomRole[] | Promise<CustomRole[]> {
  if (source === undefined) {
    return [];
  }
  const loaded: (CustomRole[] | Promise<CustomRole[]>)[] = [];
  const once = (
    read: () => CustomRole[] | Promise<CustomRole[]>,
    keep: (roles: unknown) => CustomRole[],
  ): void => {
    try {
      const roles = read();
      loaded.push(isThenable(roles) ? roles.then(keep) : keep(roles));
    } catch {
      auth.push({
        reason: "source-threw",
        source: "customRoles",
        ...sourceName(source),
      });
      loaded.push([]);
    }
  };
  let union: ReadonlySet<string> | undefined;
  const heldInAny = (): string[] => {
    union ??= new Set(heldIn(tenants));
    // The batch and shared readers must each get their own array.
    return [...union];
  };
  if (tenants.length > 1 && source.rolesForMany !== undefined) {
    const read = source.rolesForMany.bind(source);
    const asked = new Set(tenants);
    once(
      () => read(tenants, compact({ held: heldInAny(), memo })),
      (roles) => onlyOfTenants(asked, roles),
    );
  } else {
    for (const tenant of tenants) {
      try {
        loaded.push(
          source.rolesFor(tenant, compact({ held: heldIn([tenant]), memo })),
        );
      } catch {
        auth.push({
          reason: "source-threw",
          source: "customRoles",
          ...sourceName(source),
        });
        loaded.push([]);
      }
    }
  }
  if (globalHeld !== undefined && source.globalRoles !== undefined) {
    const read = source.globalRoles.bind(source);
    once(() => read(compact({ held: globalHeld, memo })), onlyGlobal);
  }
  if (tenants.length > 0 && source.sharedRoles !== undefined) {
    const read = source.sharedRoles.bind(source);
    once(() => read(compact({ held: heldInAny(), memo })), onlyShared);
  }
  if (loaded.some((item) => isThenable(item))) {
    return Promise.all(
      loaded.map((item) =>
        Promise.resolve(item).catch((): CustomRole[] => {
          auth.push({
            reason: "source-threw",
            source: "customRoles",
            ...sourceName(source),
          });
          return [];
        }),
      ),
    ).then((lists) => lists.flat());
  }
  // SAFETY: the branch above returns when any item is a thenable, so every item is a list.
  return (loaded as CustomRole[][]).flat();
}

function stringList(value: unknown): readonly string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}

/**
 * `CustomRoleSource.assignable` per tenant; `undefined` when the source has no
 * `assignable`. A tenant whose call throws or answers junk assigns nothing.
 */
export function assignableNamesFor(
  source: CustomRoleSource | undefined,
  tenants: readonly string[],
  auth: AuthEvent[],
):
  | ReadonlyMap<string, readonly string[]>
  | Promise<ReadonlyMap<string, readonly string[]>>
  | undefined {
  if (source?.assignable === undefined) {
    return undefined;
  }
  const failed = (): string[] => {
    auth.push({
      reason: "source-threw",
      source: "customRoles",
      ...sourceName(source),
    });
    return [];
  };
  const loaded = tenants.map((tenant) => {
    try {
      return source.assignable?.(tenant) ?? [];
    } catch {
      return failed();
    }
  });
  const toMap = (lists: readonly unknown[]): Map<string, readonly string[]> =>
    new Map(tenants.map((tenant, index) => [tenant, stringList(lists[index])]));
  if (loaded.some((item) => isThenable(item))) {
    return Promise.all(
      loaded.map((item) => Promise.resolve(item).catch(failed)),
    ).then(toMap);
  }
  return toMap(loaded);
}

/**
 * The declared role names among `names`. A custom role of `tenant` is known but
 * contributes no declared name: its grants are resolved separately
 * (`customGrantsFor`), bounded by the ceiling. A tenant's custom role is
 * unknown inside another tenant and for a membership without one.
 */
export function expandRoleNames(
  names: readonly string[],
  declared: ReadonlySet<string>,
  custom: readonly CustomRole[],
  tenant: string | undefined,
  lookup?: CustomRoleNames,
): ExpandedRoleNames {
  if (lookup === undefined) {
    return expandUncached(names, declared, (name) =>
      isCustomRoleName(name, custom, tenant),
    );
  }
  let byTenant = lookup.expanded.get(names);
  if (byTenant === undefined) {
    byTenant = new Map();
    lookup.expanded.set(names, byTenant);
  }
  const known = byTenant.get(tenant);
  if (known !== undefined) {
    return known;
  }
  const made = expandUncached(names, declared, (name) =>
    isKnownCustomRole(lookup, name, tenant),
  );
  byTenant.set(tenant, made);
  return made;
}

function expandUncached(
  names: readonly string[],
  declared: ReadonlySet<string>,
  isCustom: (name: string) => boolean,
): ExpandedRoleNames {
  const resolved = new Set<string>();
  const unknown: string[] = [];
  for (const name of names) {
    if (declared.has(name)) {
      resolved.add(name);
    } else if (!isCustom(name)) {
      unknown.push(name);
    }
  }
  return { roles: [...resolved], unknown };
}
