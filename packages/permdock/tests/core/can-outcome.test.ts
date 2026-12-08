import { describe, expect, it } from "vitest";

import type { DecisionEvent } from "../../src/core/event-types.ts";
import type { Principal } from "../../src/core/subject.ts";

import { allow } from "../../src/core/grant-builders.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { parityCases } from "../support/parity-cases.ts";

const now = { epochMilliseconds: Date.UTC(2026, 0, 1) };

describe("can() against decide()", () => {
  it.each(parityCases())(
    "answers whether decide() grants, heard or not: $name",
    ({ build, permissions, rows }) => {
      const quiet = build();
      const heard = build();
      const events: DecisionEvent[] = [];
      heard.on("decision", (event) => {
        // SAFETY: the instance emits a DecisionEvent on every 'decision' event.
        events.push(event as DecisionEvent);
      });
      for (const permission of permissions) {
        for (const row of rows) {
          for (const options of [{ now }, { now, trusted: true }]) {
            const granted =
              build().decide(permission, row, options).outcome === "granted";
            expect([
              permission.key,
              quiet.can(permission, row, options),
            ]).toStrictEqual([permission.key, granted]);
            expect(heard.can(permission, row, options)).toBe(granted);
          }
        }
      }
      expect(events).toHaveLength(permissions.length * rows.length * 2);
      expect(events.every((event) => event.call === "can")).toBe(true);
    },
  );

  const permissions = definePermissions({
    note: resource({
      actions: ["create", "read"],
      relations: { org: { field: "orgId", memberOf: "tenant" } },
    }),
  });
  const policy = definePolicy(permissions, {
    scopes: { tenant: { key: "orgId" } },
    subject: (user: Principal) => user,
    roles: [
      role(
        "writer",
        [allow(permissions.note.create), allow(permissions.note.read)],
        { on: "tenant" },
      ),
    ],
  });
  const writer = (): ReturnType<typeof getPermDockSync> =>
    getPermDockSync(
      policy,
      {
        id: "u1",
        memberships: [{ scope: "tenant", id: "o1", roles: ["writer"] }],
      },
      { tenant: "o1" },
    );
  const unreadable = (): Record<string, unknown> =>
    Object.defineProperty({ orgId: "o1" }, "body", {
      enumerable: true,
      get(): never {
        throw new Error("unreadable");
      },
    });

  it("denies arguments a token cannot bind, as decide() throws on them", () => {
    const permdock = writer();
    const row = { id: "n1", orgId: "o1" };
    expect(permdock.can(permissions.note.read, row)).toBe(true);
    expect(() =>
      permdock.decide(permissions.note.read, row, { args: unreadable() }),
    ).toThrow("unreadable");
    expect(
      permdock.can(permissions.note.read, row, { args: unreadable() }),
    ).toBe(false);
  });

  it("denies a row without an id that a token cannot bind", () => {
    const permdock = writer();
    expect(permdock.can(permissions.note.create, { orgId: "o1" })).toBe(true);
    expect(permdock.can(permissions.note.create, unreadable())).toBe(false);
  });

  it("still reports a decision a listener hears with its token", () => {
    const permdock = writer();
    const row = { id: "n1", orgId: "o1" };
    const token = permdock.decide(permissions.note.read, row);
    const events: DecisionEvent[] = [];
    permdock.on("decision", (event) => {
      // SAFETY: the instance emits a DecisionEvent on every 'decision' event.
      events.push(event as DecisionEvent);
    });
    expect(permdock.can(permissions.note.read, row)).toBe(true);
    expect(events[0]?.token).toBe(
      token.outcome === "granted" ? token.token : undefined,
    );
  });
});
