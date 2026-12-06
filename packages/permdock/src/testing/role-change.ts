import type { RefreshTrigger } from "../client/refresh-on.ts";
import type { MemberEntry, MembershipSource } from "../core/interfaces.ts";
import type { Membership } from "../core/subject.ts";

export type RoleChangeFixture = {
  /**
   * Answers each principal's current memberships, and `version` with the number
   * of changes made to that principal. Pass it as `memberships`.
   */
  readonly memberships: MembershipSource;
  /**
   * Fires after each `change`, for `useAuthzSync({ on })` or `refreshOn`. A
   * subscriber added after a change does not see it.
   */
  readonly trigger: RefreshTrigger;
  /**
   * Replaces the memberships of `principal`, raises its version by one, then
   * fires `trigger`. Resolves to the new version.
   */
  readonly change: (
    principal: string,
    memberships: readonly Membership[],
  ) => number;
  /** The current version of `principal`; `0` before any change. */
  readonly version: (principal: string) => number;
};

/**
 * A membership source and a refresh trigger for testing a role change: render
 * or decide, call `change`, then check that the next instance, the store
 * refresh and the router refresh see the new memberships.
 */
export function roleChangeFixture(
  initial: Readonly<Record<string, readonly Membership[]>> = {},
): RoleChangeFixture {
  const held = new Map<string, readonly Membership[]>(Object.entries(initial));
  const versions = new Map<string, number>();
  const listeners = new Set<() => void>();
  const memberships: MembershipSource = Object.freeze({
    name: "roleChangeFixture",
    membershipsFor(principal: { readonly id: string }): Membership[] {
      return [...(held.get(principal.id) ?? [])];
    },
    list(query: {
      readonly scope: string;
      readonly id: string;
    }): MemberEntry[] {
      return [...held].flatMap(([id, entries]) =>
        entries
          .filter(
            (membership) =>
              membership.scope === query.scope && membership.id === query.id,
          )
          .map((membership) => ({ principal: { id }, membership })),
      );
    },
    version(principal: { readonly id: string }): number {
      return versions.get(principal.id) ?? 0;
    },
  });
  return Object.freeze({
    memberships,
    trigger(refresh: () => void): () => void {
      listeners.add(refresh);
      return (): void => {
        listeners.delete(refresh);
      };
    },
    change(principal: string, next: readonly Membership[]): number {
      held.set(principal, [...next]);
      const version = (versions.get(principal) ?? 0) + 1;
      versions.set(principal, version);
      for (const listener of listeners) {
        listener();
      }
      return version;
    },
    version(principal: string): number {
      return versions.get(principal) ?? 0;
    },
  });
}
