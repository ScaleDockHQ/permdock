import type {
  EntitlementSource,
  MemberEntry,
  MembershipSource,
  CustomRoleSource,
  SettingsSource,
  SnapshotSource,
  TenantSettings,
} from "./interfaces.ts";
import type { Snapshot } from "./snapshot-types.ts";
import type { CustomRole, Membership, Subject } from "./subject.ts";

export function memoryEntitlementSource(
  entries: Readonly<Record<string, readonly string[]>>,
): EntitlementSource {
  return {
    entitlementsFor(_principal, options): string[] {
      return options.tenant === undefined
        ? []
        : [...(entries[options.tenant] ?? [])];
    },
  };
}

export function memorySettingsSource(
  settings: Readonly<Record<string, TenantSettings>>,
): SettingsSource {
  const byTenant = new Map(Object.entries(settings));
  return Object.freeze({
    settingsFor(tenant: string): TenantSettings | undefined {
      return byTenant.get(tenant);
    },
  });
}

/**
 * Memberships keyed by principal id; `tenant` is not a filter, as for a
 * database source. `lastUsed` holds Unix seconds by tenant, then by principal
 * id, and adds the `lastUsed` method.
 */
export function memoryMembershipSource(
  entries: Readonly<Record<string, readonly Membership[]>>,
  options: {
    readonly lastUsed?: Readonly<
      Record<string, Readonly<Record<string, number>>>
    >;
  } = {},
): MembershipSource {
  const byPrincipal = new Map(Object.entries(entries));
  const used =
    options.lastUsed === undefined
      ? undefined
      : new Map(
          Object.entries(options.lastUsed).map(([tenant, readings]) => [
            tenant,
            new Map(Object.entries(readings)),
          ]),
        );
  return Object.freeze({
    ...(used === undefined
      ? {}
      : {
          lastUsed(query: {
            readonly tenant: string;
            readonly principals: readonly string[];
          }): ReadonlyMap<string, number> {
            const readings = used.get(query.tenant);
            const found = new Map<string, number>();
            for (const id of query.principals) {
              const at = readings?.get(id);
              if (at !== undefined) {
                found.set(id, at);
              }
            }
            return found;
          },
        }),
    membershipsFor(principal: { readonly id: string }): Membership[] {
      return [...(byPrincipal.get(principal.id) ?? [])];
    },
    list(query: {
      readonly scope: string;
      readonly id: string;
    }): MemberEntry[] {
      const members: MemberEntry[] = [];
      for (const [id, memberships] of byPrincipal) {
        for (const membership of memberships) {
          if (membership.scope === query.scope && membership.id === query.id) {
            members.push({ principal: { id }, membership });
          }
        }
      }
      return members;
    },
  });
}

/**
 * The memberships `subject`'s principal carries, as a `MembershipSource` for
 * `permdockFor` and `snapshotFor`. It answers for that principal only; any
 * other principal has none.
 */
export function subjectMembershipSource(subject: Subject): MembershipSource {
  const principal = subject.principal;
  return memoryMembershipSource(
    principal === null ? {} : { [principal.id]: principal.memberships ?? [] },
  );
}

/** A snapshot held in memory; `set` replaces it and notifies every subscriber. */
export function memorySnapshotSource(
  initial: Snapshot | string,
): SnapshotSource & { set: (snapshot: Snapshot | string) => void } {
  let current = initial;
  const listeners = new Set<() => void>();
  return Object.freeze({
    get: (): Snapshot | string => current,
    subscribe(listener: () => void): () => void {
      listeners.add(listener);
      return (): void => {
        listeners.delete(listener);
      };
    },
    set(snapshot: Snapshot | string): void {
      current = snapshot;
      for (const listener of listeners) {
        listener();
      }
    },
  });
}

export function memoryCustomRoleSource(
  customRoles: readonly CustomRole[],
): CustomRoleSource {
  const byTenant = new Map<string, CustomRole[]>();
  const global: CustomRole[] = [];
  const shared: CustomRole[] = [];
  for (const role of customRoles) {
    if (role.shared === true) {
      shared.push(role);
      continue;
    }
    if (role.tenant === undefined) {
      global.push(role);
      continue;
    }
    const list = byTenant.get(role.tenant) ?? [];
    list.push(role);
    byTenant.set(role.tenant, list);
  }
  return {
    rolesFor(tenant: string): CustomRole[] {
      return [...(byTenant.get(tenant) ?? [])];
    },
    rolesForMany(tenants: readonly string[]): CustomRole[] {
      return [...new Set(tenants)].flatMap(
        (tenant) => byTenant.get(tenant) ?? [],
      );
    },
    globalRoles(): CustomRole[] {
      return [...global];
    },
    sharedRoles(): CustomRole[] {
      return [...shared];
    },
  };
}
