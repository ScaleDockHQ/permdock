import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { ClientPermDock, ClientStatus } from "../../src/client/types.ts";
import type { PermDock } from "../../src/core/permdock.ts";

import { redactionView } from "../../src/client/views.ts";
import { describe as describeDecision } from "../../src/core/describe.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow, deny } from "../../src/core/grant-builders.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { plan } from "../../src/index.ts";
import { unsigned } from "../fixtures/snapshots.ts";

const Invoice = z.object({
  id: z.string(),
  customer: z.string(),
  amount: z.number(),
  margin: z.number(),
});

const permissions = definePermissions({
  invoice: resource(Invoice, { id: "id", actions: ["read"] }),
});

const policy = definePolicy(permissions, {
  roles: [
    role("viewer", [
      allow(permissions.invoice.read, { fields: ["id", "customer"] }),
    ]),
    role("accountant", [
      allow(permissions.invoice.read),
      deny(permissions.invoice.read, { fields: ["margin"] }),
    ]),
  ],
  grants: [
    allow(permissions.invoice.read, { to: plan("pro"), fields: ["amount"] }),
  ],
  subject: (user: { roles: string[] }) => ({ id: "u1", roles: user.roles }),
});

const row = { id: "i1", customer: "Acme", amount: 120, margin: 30 };

function client(
  roles: string[],
  status: ClientStatus = "ready",
): ClientPermDock {
  const local: PermDock = fromSnapshot(
    unsigned(getPermDockSync(policy, { roles }).snapshot()),
  );
  // SAFETY: a ClientPermDock is a PermDock plus store methods; redactionView reads only status from them.
  return new Proxy(local, {
    get: (target, key, receiver) =>
      key === "status" ? () => status : Reflect.get(target, key, receiver),
  }) as ClientPermDock;
}

function view(roles: string[], status?: ClientStatus) {
  return redactionView(
    client(roles, status),
    permissions.invoice.read,
    row,
    (decision) => describeDecision(decision),
  );
}

describe(redactionView, () => {
  it("shows only the fields the role's grants list", () => {
    const redaction = view(["viewer"]);
    expect({
      allowed: redaction.allowed,
      customer: redaction.visible("customer"),
      amount: redaction.visible("amount"),
      margin: redaction.visible("margin"),
    }).toStrictEqual({
      allowed: true,
      customer: true,
      amount: false,
      margin: false,
    });
  });

  it("lets a field deny hide one field of an unrestricted allow", () => {
    const redaction = view(["accountant"]);
    expect(redaction.visible("amount")).toBe(true);
    expect(redaction.visible("margin")).toBe(false);
    expect(redaction.field("margin").reason.kind).toBe("denied");
  });

  it("names the plan that would show a field", () => {
    expect(view(["viewer"]).field("amount").upgrade).toStrictEqual(["pro"]);
  });

  it("hides every field while the snapshot is pending", () => {
    const redaction = view(["accountant"], "pending");
    expect({
      pending: redaction.pending,
      allowed: redaction.allowed,
      customer: redaction.field("customer"),
    }).toMatchObject({
      pending: true,
      allowed: false,
      customer: { visible: false, pending: true },
    });
  });

  it("hides every field when the row is not readable", () => {
    const redaction = view([]);
    expect(redaction.allowed).toBe(false);
    expect(redaction.visible("id")).toBe(false);
  });

  it("decides each field once", () => {
    const redaction = view(["viewer"]);
    expect(redaction.field("customer")).toBe(redaction.field("customer"));
  });
});
