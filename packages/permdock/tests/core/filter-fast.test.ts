import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { Principal, SinkEvent } from "../../src/index.ts";

import {
  allow,
  definePermissions,
  definePolicy,
  defineRoles,
  deny,
  getPermDockSync,
  memoryCustomRoleSource,
  principal as principalRef,
  resource,
  role,
} from "../../src/index.ts";

describe("filter() scope-key fast path", () => {
  it("matches can() across tenants, missing fields and 10k rows", () => {
    const permissions = definePermissions({
      invoice: resource({
        actions: ["read", "update"],
        relations: {
          organization: { field: "organizationId", memberOf: "organization" },
        },
      }),
    });
    const policy = definePolicy(permissions, {
      scopes: { organization: { key: "organizationId" } },
      roles: [
        role("member", [allow(permissions.invoice.read)], {
          on: "organization",
        }),
      ],
      subject: (value: Principal) => value,
    });
    const subject: Principal = {
      id: "u1",
      tenant: "o1",
      roles: [],
      memberships: [
        { scope: "organization", id: "o1", roles: ["member"] },
        { scope: "organization", id: "o3", roles: ["member"] },
      ],
    };
    const pd = getPermDockSync(policy, subject);
    const edgeRows = [
      { id: "1", organizationId: "o1" },
      { id: "2", organizationId: "o2" },
      { id: "3", organizationId: "o3" },
      { id: "4", organizationId: undefined },
      { id: "5", organizationId: null },
      { id: "6" },
    ];
    const filteredEdge = pd.filter(permissions.invoice.read, edgeRows);
    const expectedEdge = edgeRows.filter((row) =>
      pd.can(permissions.invoice.read, row),
    );
    expect(filteredEdge).toStrictEqual(expectedEdge);
    expect(filteredEdge.map((row) => row.id)).toStrictEqual(["1"]);

    const rows = Array.from({ length: 10_000 }, (_, i) => ({
      id: `inv-${String(i)}`,
      organizationId: i % 2 === 0 ? "o1" : "o2",
    }));
    const kept = pd.filter(permissions.invoice.read, rows);
    expect(kept).toHaveLength(5000);
    expect(kept[0]?.id).toBe("inv-0");
    expect(kept[4999]?.id).toBe("inv-9998");
  });

  it("bails out for row conditions, deny conditions, approvals, untrusted schemas and audited resources", () => {
    const DocSchema = z.object({
      id: z.string(),
      organizationId: z.string(),
      ownerId: z.string(),
      secret: z.boolean(),
    });
    const permissions = definePermissions({
      doc: resource(DocSchema, {
        actions: ["read", "delete"],
        relations: {
          organization: { field: "organizationId", memberOf: "organization" },
        },
      }),
      auditLog: resource({
        actions: ["read"],
        audit: { reads: "logged", purposes: ["compliance"] },
        relations: {
          organization: { field: "organizationId", memberOf: "organization" },
        },
      }),
    });
    const events: SinkEvent[] = [];
    const policy = definePolicy(permissions, {
      scopes: { organization: { key: "organizationId" } },
      roles: [
        role(
          "member",
          [
            allow(permissions.doc.read, {
              where: { ownerId: principalRef.id },
            }),
            deny(permissions.doc.read, { where: { secret: true } }),
            allow(permissions.doc.delete, { approval: { by: "admin" } }),
            allow(permissions.auditLog.read),
          ],
          { on: "organization" },
        ),
      ],
      subject: (value: Principal) => value,
    });
    const subject: Principal = {
      id: "u1",
      tenant: "o1",
      roles: [],
      memberships: [{ scope: "organization", id: "o1", roles: ["member"] }],
    };
    const pd = getPermDockSync(
      policy,
      { principal: subject, context: { purpose: ["compliance"] } },
      {
        sink: {
          write: (batch) => {
            events.push(...batch);
          },
        },
      },
    );

    const docs = [
      { id: "d1", organizationId: "o1", ownerId: "u1", secret: false },
      { id: "d2", organizationId: "o1", ownerId: "u1", secret: true },
      { id: "d3", organizationId: "o1", ownerId: "u2", secret: false },
      { id: "d4", organizationId: "o1", ownerId: "u1", secret: false },
    ];
    expect(
      pd.filter(permissions.doc.read, docs).map((d) => d.id),
    ).toStrictEqual(["d1", "d4"]);
    expect(pd.filter(permissions.doc.delete, docs)).toStrictEqual([]);

    const rawDocs: readonly unknown[] = [
      { id: "d1", organizationId: "o1", ownerId: "u1", secret: false },
      { id: 123, organizationId: "o1", ownerId: "u1", secret: false },
    ];
    // SAFETY: deliberately passes an invalid row under trusted: false to exercise schema validation.
    const mixed = rawDocs as typeof docs;
    expect(
      pd
        .filter(permissions.doc.read, mixed, { trusted: false })
        .map((d) => d.id),
    ).toStrictEqual(["d1"]);

    events.length = 0;
    const logs = [
      { id: "l1", organizationId: "o1" },
      { id: "l2", organizationId: "o1" },
      { id: "l3", organizationId: "o2" },
    ];
    expect(
      pd.filter(permissions.auditLog.read, logs).map((l) => l.id),
    ).toStrictEqual(["l1", "l2"]);
    // Audited reads still emit one read-audit decision event per granted row.
    expect(
      events.filter(
        (e) =>
          e.type === "decision" &&
          e.audit === "read" &&
          e.permission === "auditLog.read",
      ),
    ).toHaveLength(2);
  });

  it("handles nested scopes and custom role grants accurately", () => {
    const permissions = definePermissions({
      task: resource({
        actions: ["read"],
        relations: {
          organization: { field: "organizationId", memberOf: "organization" },
          project: { field: "projectId", memberOf: "project" },
        },
      }),
    });
    const roles = defineRoles({ viewer: { on: "project", assignable: true } });
    const policy = definePolicy(
      { permissions, roles },
      {
        scopes: {
          organization: { key: "organizationId" },
          project: { key: "projectId", within: "organization" },
        },
        grants: [allow(permissions.task.read, { to: roles.viewer })],
        subject: (value: Principal) => value,
      },
    );
    const subject: Principal = {
      id: "u1",
      tenant: "o1",
      roles: [],
      memberships: [
        {
          scope: "project",
          id: "p1",
          within: { organization: "o1" },
          roles: ["custom-reader"],
        },
      ],
    };
    const pd = getPermDockSync(policy, subject, {
      customRoles: memoryCustomRoleSource([
        {
          tenant: "o1",
          name: "custom-reader",
          scope: "project",
          id: "p1",
          grants: [{ permission: "task.read" }],
        },
      ]),
    });
    const tasks = [
      { id: "t1", organizationId: "o1", projectId: "p1" },
      { id: "t2", organizationId: "o1", projectId: "p2" },
      { id: "t3", organizationId: "o2", projectId: "p1" },
      { id: "t4", organizationId: "o1", projectId: "p1" },
    ];
    expect(
      pd.filter(permissions.task.read, tasks).map((t) => t.id),
    ).toStrictEqual(["t1", "t4"]);
  });

  it("bails out for resource-scoped roles and validate: 'always'", () => {
    const ItemSchema = z.object({ id: z.string(), folderId: z.string() });
    const permissions = definePermissions({
      folder: resource({ actions: ["read"] }),
      item: resource(ItemSchema, {
        parent: { field: "folderId", resource: "folder" },
        actions: ["inFolder", "read"],
      }),
    });
    const roles = defineRoles({ editor: { assignable: true }, reader: {} });
    const policy = definePolicy(
      { permissions, roles },
      {
        validate: "always",
        subject: (value: Principal) => value,
        roles: [
          role(roles.editor, [allow(permissions.item.inFolder)], {
            on: permissions.folder,
          }),
          role(roles.reader, [allow(permissions.item.read)]),
        ],
      },
    );
    const subject: Principal = {
      id: "u1",
      roles: ["reader"],
      memberships: [
        { on: { resource: "folder", id: "f1" }, roles: ["editor"] },
      ],
    };
    const pd = getPermDockSync(policy, subject);
    const items = [
      { id: "i1", folderId: "f1" },
      { id: "i2", folderId: "f2" },
      { id: "i3", folderId: "f1" },
    ];
    expect(
      pd.filter(permissions.item.inFolder, items).map((row) => row.id),
    ).toStrictEqual(["i1", "i3"]);

    const mixed: readonly unknown[] = [
      { id: "i1", folderId: "f1" },
      { id: 42, folderId: "f1" },
    ];
    // SAFETY: deliberately passes an invalid row under validate: 'always' to exercise schema validation.
    expect(
      pd
        .filter(permissions.item.read, mixed as typeof items)
        .map((row) => row.id),
    ).toStrictEqual(["i1"]);
  });
});
