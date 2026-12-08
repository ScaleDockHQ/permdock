import { describe, expect, it } from "vitest";

import type { CustomRoleSource } from "../../src/core/interfaces.ts";
import type { CustomRole, Principal } from "../../src/index.ts";

import { memoryCustomRoleSource } from "../../src/core/memory-sources.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import {
  assets,
  customRoles,
  permissions,
  personas,
  policy,
} from "../fixtures/named-scopes.ts";
import { defined } from "../support/defined.ts";

function recording(source: CustomRoleSource): {
  readonly source: CustomRoleSource;
  readonly calls: [string, readonly string[] | undefined][];
} {
  const calls: [string, readonly string[] | undefined][] = [];
  return {
    calls,
    source: {
      rolesFor(tenant, context) {
        calls.push([tenant, context?.held]);
        return source.rolesFor(tenant, context);
      },
    },
  };
}

describe("CustomRoleSource.rolesFor receives the held role names", () => {
  it("passes each tenant's live membership roles, nested scopes included", async () => {
    const { source, calls } = recording(memoryCustomRoleSource(customRoles));
    const principal: Principal = {
      ...personas.staffContact,
      memberships: [
        ...(personas.staffContact.memberships ?? []),
        {
          scope: "organization",
          id: "B",
          roles: ["admin"],
          via: "staff",
          expiresAt: 1,
        },
      ],
    };
    getPermDockSync(policy, principal, { customRoles: source });
    expect(calls).toStrictEqual([
      ["T", ["member"]],
      ["B", ["contact"]],
    ]);
  });

  it("passes every tenant its own names, in membership order, and the shared read their union", () => {
    const calls: [string, readonly string[]][] = [];
    const source: CustomRoleSource = {
      rolesFor(tenant, context): CustomRole[] {
        const held = context?.held ?? [];
        calls.push([tenant, [...held]]);
        // SAFETY: the list is a plain array at runtime; a source that writes to its own copy must not reach another call.
        (held as string[]).push("written-by-the-source");
        return [];
      },
      sharedRoles(context): CustomRole[] {
        calls.push(["shared", [...(context?.held ?? [])]]);
        return [];
      },
    };
    const principal: Principal = {
      id: "u_many",
      memberships: [
        {
          scope: "organization",
          id: "T",
          roles: ["member", "admin"],
          via: "staff",
        },
        { scope: "organization", id: "B", roles: ["viewer"], via: "staff" },
        {
          scope: "organization",
          id: "T",
          roles: ["admin", "owner"],
          via: "staff",
        },
        {
          scope: "customer",
          id: "C",
          within: { organization: "B" },
          roles: ["contact"],
          via: "contact",
        },
        {
          scope: "organization",
          id: "B",
          roles: ["owner"],
          via: "staff",
          keep: ["quote.read"],
        },
        {
          scope: "organization",
          id: "X",
          roles: ["admin"],
          via: "staff",
          expiresAt: 1,
        },
      ],
    };
    getPermDockSync(policy, principal, { customRoles: source });
    expect(calls).toStrictEqual([
      ["T", ["member", "admin", "owner"]],
      ["B", ["viewer", "contact"]],
      ["shared", ["member", "admin", "owner", "viewer", "contact"]],
    ]);
  });

  it("lets a source skip its read when every held role is declared", async () => {
    const declared = new Set(policy.rolesByName.keys());
    const reads: string[] = [];
    const source: CustomRoleSource = {
      rolesFor(tenant, context): CustomRole[] {
        if (context?.held.every((name) => declared.has(name)) === true) {
          return [];
        }
        reads.push(tenant);
        return customRoles.filter((role) => role.tenant === tenant);
      },
    };
    const admin = getPermDockSync(policy, personas.admin, {
      customRoles: source,
    });
    expect(admin.can(permissions.asset.delete, defined(assets[0]))).toBe(true);
    const mechanic = getPermDockSync(policy, personas.mechanic, {
      customRoles: source,
    });
    expect(reads).toStrictEqual(["T"]);
    expect(mechanic.can(permissions.asset.update, defined(assets[0]))).toBe(
      true,
    );
    expect(mechanic.can(permissions.asset.delete, defined(assets[0]))).toBe(
      false,
    );
  });
});
