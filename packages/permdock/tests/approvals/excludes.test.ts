import { describe, expect, it } from "vitest";

import type { RelationSource } from "../../src/core/interfaces.ts";
import type { Subject } from "../../src/core/subject.ts";

import {
  approvalsHandler,
  memoryApprovalStore,
  requestApproval,
  resolveApproval,
} from "../../src/approvals/index.ts";
import {
  allow,
  anyOf,
  definePermissions,
  definePolicy,
  getPermDockSync,
  memoryRelationSource,
  relation,
  resource,
  role,
  user,
} from "../../src/index.ts";

const permissions = definePermissions({
  bill: resource({
    actions: ["pay"],
    relations: {
      org: { field: "orgId", memberOf: "tenant" },
      preparer: { field: "enteredBy" },
    },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  roles: [
    role(
      "clerk",
      [
        allow(permissions.bill.pay, {
          approval: {
            by: anyOf(user("ann"), user("bob"), user("cy")),
            excludes: [relation(permissions.bill, "preparer")],
          },
        }),
      ],
      { on: "tenant" },
    ),
  ],
  subject: (person: { readonly id: string } | null) =>
    person === null ? null : { id: person.id },
});

const rows = { bill: [{ id: "b1", orgId: "o1", enteredBy: "ann" }] };
const relations = memoryRelationSource(permissions, { rows });

function inTenant(id: string, roles: readonly string[] = []): Subject {
  return {
    principal: {
      id,
      tenant: "o1",
      roles: [],
      memberships: [{ scope: "tenant", id: "o1", roles: [...roles] }],
    },
    context: {},
  };
}

async function pending(requester = "bob") {
  const store = memoryApprovalStore();
  const permdock = getPermDockSync(policy, inTenant(requester, ["clerk"]));
  const decision = permdock.decide(permissions.bill.pay, {
    id: "b1",
    orgId: "o1",
    enteredBy: "ann",
  });
  if (decision.outcome !== "approval-required") {
    throw new Error(`expected approval-required, got ${decision.outcome}`);
  }
  const request = await requestApproval(store, decision, {
    permission: permissions.bill.pay,
    resource: { type: "bill", id: "b1" },
    subject: permdock.subject,
  });
  return { store, request };
}

describe("approval excludes", () => {
  it("stores the selectors on the request", async () => {
    const { request } = await pending();
    expect(request.approvers?.excludes).toStrictEqual([
      relation(permissions.bill, "preparer"),
    ]);
  });

  it("refuses the person named on the row when a colleague requested", async () => {
    const { store, request } = await pending("bob");
    await expect(
      resolveApproval(
        store,
        request.token,
        { status: "approved", by: inTenant("ann") },
        { relations, permissions },
      ),
    ).rejects.toMatchObject({ code: "approver-not-eligible" });
  });

  it("lets another approver through", async () => {
    const { store, request } = await pending("bob");
    const resolved = await resolveApproval(
      store,
      request.token,
      { status: "approved", by: inTenant("cy") },
      { relations, permissions },
    );
    expect(resolved.status).toBe("approved");
  });

  it("refuses every approver without a relation source", async () => {
    const { store, request } = await pending("bob");
    await expect(
      resolveApproval(
        store,
        request.token,
        { status: "approved", by: inTenant("cy") },
        { permissions },
      ),
    ).rejects.toMatchObject({ code: "approver-not-eligible" });
  });

  it("refuses every approver when the relation read fails", async () => {
    const broken: RelationSource = {
      ancestors: () => {
        throw new Error("down");
      },
      related: () => {
        throw new Error("down");
      },
    };
    const { store, request } = await pending("bob");
    await expect(
      resolveApproval(
        store,
        request.token,
        { status: "approved", by: inTenant("cy") },
        { relations: broken, permissions },
      ),
    ).rejects.toMatchObject({ code: "approver-not-eligible" });
  });

  it("refuses the person named on the row through the handler", async () => {
    const { store, request } = await pending("bob");
    const url = `https://api.example.com/approvals/${encodeURIComponent(request.id)}/approve`;
    const refused = await approvalsHandler(store, {
      subject: () => inTenant("ann"),
      relations,
      permissions,
    })(new Request(url, { method: "POST" }));
    expect(refused.status).toBe(403);
    const allowed = await approvalsHandler(store, {
      subject: () => inTenant("cy"),
      relations,
      permissions,
    })(new Request(url, { method: "POST" }));
    expect(allowed.status).toBe(200);
  });

  it("rejects an excludes selector that is not declared", () => {
    expect(() =>
      definePolicy(permissions, {
        scopes: { tenant: { key: "orgId" } },
        subject: () => null,
        roles: [
          role(
            "x",
            [
              allow(permissions.bill.pay, {
                approval: {
                  by: user("ann"),
                  excludes: [relation(permissions.bill, "missing")],
                },
              }),
            ],
            { on: "tenant" },
          ),
        ],
      }),
    ).toThrow(/not declared/u);
  });
});
