import { describe, expect, it } from "vitest";

import type { PermDock } from "../../src/core/permdock.ts";
import type { Principal } from "../../src/core/subject.ts";

import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { authenticated, plan } from "../../src/core/grantee.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { parseSnapshot } from "../../src/core/snapshot.ts";

async function both(
  policy: Parameters<typeof getPermDockSync<Principal>>[0],
  user: Principal,
): Promise<readonly [PermDock, PermDock]> {
  const server = getPermDockSync(policy, user);
  const client = fromSnapshot(parseSnapshot(JSON.stringify(server.snapshot())));
  return [server, client];
}

describe("snapshot parity", () => {
  const permissions = definePermissions({
    doc: resource({ id: "uuid", actions: ["read"] }),
    note: resource({ actions: ["read"] }),
  });

  it("reads a resource's own id field for a membership on one row", async () => {
    const policy = definePolicy(permissions, {
      subject: (user: Principal) => user,
      roles: [
        role("watcher", [allow(permissions.doc.read)], { on: permissions.doc }),
      ],
    });
    const user: Principal = {
      id: "u1",
      memberships: [{ on: { resource: "doc", id: "d1" }, roles: ["watcher"] }],
    };
    const [server, client] = await both(policy, user);
    expect(parseSnapshot(JSON.stringify(server.snapshot())).ids).toStrictEqual({
      doc: "uuid",
    });
    for (const permdock of [server, client]) {
      expect(permdock.can(permissions.doc.read, { uuid: "d1" })).toBe(true);
      expect(permdock.can(permissions.doc.read, { uuid: "d2" })).toBe(false);
      expect(permdock.can(permissions.doc.read, { id: "d1" })).toBe(false);
    }
  });

  it("leaves ids out when every resource reads id", async () => {
    const policy = definePolicy(permissions, {
      subject: (user: Principal) => user,
      roles: [role("reader", [allow(permissions.note.read)])],
    });
    const [server] = await both(policy, { id: "u1", roles: ["reader"] });
    expect(parseSnapshot(JSON.stringify(server.snapshot()))).not.toHaveProperty(
      "ids",
    );
  });

  it("counts a seat held in a named scope the same way", async () => {
    const policy = definePolicy(permissions, {
      scopes: { org: { key: "org_id" } },
      subject: (user: Principal) => user,
      grants: [allow(permissions.note.read, { to: plan("pro") })],
    });
    const user: Principal = {
      id: "u1",
      tenant: "o1",
      memberships: [
        { scope: "org", id: "o1", roles: [], entitlements: ["pro"] },
      ],
    };
    const [server, client] = await both(policy, user);
    expect(server.can(permissions.note.read, {})).toBe(true);
    expect(client.can(permissions.note.read, {})).toBe(true);
  });

  it("answers false from can when reading the row throws", async () => {
    const policy = definePolicy(permissions, {
      subject: (user: Principal) => user,
      grants: [
        allow(permissions.note.read, {
          to: authenticated(),
          where: { owner: { eq: "u1" } },
        }),
      ],
    });
    const row = {
      get owner(): string {
        throw new Error("getter");
      },
    };
    for (const permdock of await both(policy, { id: "u1" })) {
      expect(permdock.can(permissions.note.read, row)).toBe(false);
    }
  });

  it("grants through a plain allow whatever its order with an approval allow", async () => {
    for (const grants of [
      [
        allow(permissions.note.read, { approval: "human" }),
        allow(permissions.note.read),
      ],
      [
        allow(permissions.note.read),
        allow(permissions.note.read, { approval: "human" }),
      ],
    ]) {
      const policy = definePolicy(permissions, {
        subject: (user: Principal) => user,
        roles: [role("reader", grants)],
      });
      const [server, client] = await both(policy, {
        id: "u1",
        roles: ["reader"],
      });
      for (const permdock of [server, client]) {
        expect(permdock.decide(permissions.note.read, {}).outcome).toBe(
          "granted",
        );
      }
    }
  });
});
