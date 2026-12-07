import { describe, expect, it } from "vitest";

import type { AuthEvent, DecisionEvent } from "../../src/core/event-types.ts";
import type { Principal } from "../../src/core/subject.ts";

import { BOUNDED_LIMIT } from "../../src/core/bounded-map.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { parityCases } from "../support/parity-cases.ts";

const now = { epochMilliseconds: Date.UTC(2026, 0, 1) };

describe("what an instance remembers between calls", () => {
  it.each(parityCases())(
    "decides the third time as a new instance does the first: $name",
    ({ build, permissions, rows }) => {
      const used = build();
      for (const permission of permissions) {
        for (const row of rows) {
          const options = { now, explain: true, trusted: true };
          used.decide(permission, row, options);
          used.can(permission, row, options);
          expect(used.decide(permission, row, options)).toStrictEqual(
            build().decide(permission, row, options),
          );
        }
      }
    },
  );

  const permissions = definePermissions({
    note: resource({
      actions: ["read"],
      relations: { org: { field: "orgId", memberOf: "tenant" } },
    }),
  });
  const policy = definePolicy(permissions, {
    scopes: { tenant: { key: "orgId" } },
    subject: (user: Principal) => user,
    roles: [role("reader", [allow(permissions.note.read)], { on: "tenant" })],
  });

  it("names an unknown membership role once in every decision", () => {
    const permdock = getPermDockSync(
      policy,
      {
        id: "u1",
        memberships: [{ scope: "tenant", id: "o1", roles: ["ghost"] }],
      },
      { tenant: "o1" },
    );
    const denials = [1, 2, 3].map(() => {
      const decision = permdock.decide(permissions.note.read, { orgId: "o1" });
      return decision.outcome === "denied" ? decision.denials : [];
    });
    expect(denials[0]).toContainEqual({
      role: "ghost",
      reason: "unknown-role",
    });
    expect(denials[1]).toStrictEqual(denials[0]);
    expect(denials[2]).toStrictEqual(denials[0]);
  });

  it("builds a tenant view on every call, each with its own listeners", () => {
    const root = getPermDockSync(policy, {
      id: "u1",
      memberships: [{ scope: "tenant", id: "o1", roles: ["reader"] }],
    });
    const first = root.tenant("o1");
    const second = root.tenant("o1");
    expect(second).not.toBe(first);
    const heard: string[] = [];
    first.on("decision", (event) => {
      // SAFETY: the instance emits a DecisionEvent on every 'decision' event.
      heard.push((event as DecisionEvent).permission);
    });
    expect(second.can(permissions.note.read, { orgId: "o1" })).toBe(true);
    expect(root.can(permissions.note.read, { orgId: "o1" })).toBe(false);
    expect(heard).toStrictEqual([]);
    expect(first.can(permissions.note.read, { orgId: "o1" })).toBe(true);
    expect(heard).toStrictEqual(["note.read"]);
  });

  it.each(parityCases())(
    "answers in a tenant or team view as a view of a new instance: $name",
    ({ build, permissions: leaves, rows }) => {
      const used = build();
      const options = { now, explain: true, trusted: true };
      for (const view of [
        (permdock: ReturnType<typeof build>) => permdock.tenant("acme"),
        (permdock: ReturnType<typeof build>) => permdock.tenant("T"),
        (permdock: ReturnType<typeof build>) => permdock.tenant("nowhere"),
        (permdock: ReturnType<typeof build>) => permdock.team("t1"),
        (permdock: ReturnType<typeof build>) =>
          permdock.tenant("B").team("t1").tenant("T"),
      ]) {
        for (const permission of leaves) {
          for (const row of rows) {
            view(used).can(permission, row, options);
            expect(view(used).decide(permission, row, options)).toStrictEqual(
              view(build()).decide(permission, row, options),
            );
          }
        }
      }
    },
  );

  it("answers for more tenants than it remembers", () => {
    const count = BOUNDED_LIMIT + 20;
    const ids = Array.from({ length: count }, (_, index) => `o${index}`);
    const root = getPermDockSync(policy, {
      id: "u1",
      memberships: ids.map((id, index) => ({
        scope: "tenant",
        id,
        roles: index % 2 === 0 ? ["reader"] : [],
      })),
    });
    for (const round of [1, 2]) {
      for (const [index, id] of ids.entries()) {
        const view = root.tenant(id);
        expect([
          round,
          id,
          view.can(permissions.note.read, { orgId: id }),
        ]).toStrictEqual([round, id, index % 2 === 0]);
        expect(view.can(permissions.note.read, { orgId: "elsewhere" })).toBe(
          false,
        );
        expect(view.subject.principal?.tenant).toBe(id);
      }
    }
  });

  it("answers from a snapshot for more tenants than it remembers", () => {
    const ids = Array.from(
      { length: BOUNDED_LIMIT + 20 },
      (_, index) => `o${index}`,
    );
    const local = fromSnapshot(
      getPermDockSync(policy, {
        id: "u1",
        memberships: ids.map((id, index) => ({
          scope: "tenant",
          id,
          roles: index % 2 === 0 ? ["reader"] : [],
        })),
      }).snapshot({ tenants: "all" }),
    );
    const first = local.tenant("o0");
    expect(local.tenant("o0")).toBe(first);
    for (const round of [1, 2]) {
      for (const [index, id] of ids.entries()) {
        expect([
          round,
          id,
          local.tenant(id).can(permissions.note.read, { orgId: id }),
        ]).toStrictEqual([round, id, index % 2 === 0]);
      }
    }
  });

  it("reports an unknown global role on every call", () => {
    const permdock = getPermDockSync(policy, { id: "u1", roles: ["ghost"] });
    const events: AuthEvent[] = [];
    permdock.on("auth", (event) => {
      // SAFETY: the instance emits an AuthEvent on every 'auth' event.
      events.push(event as AuthEvent);
    });
    const before = events.length;
    permdock.can(permissions.note.read, { orgId: "o1" });
    permdock.can(permissions.note.read, { orgId: "o1" });
    expect(events.slice(before)).toStrictEqual([
      { reason: "unknown-role", source: "roles" },
      { reason: "unknown-role", source: "roles" },
    ]);
  });
});
