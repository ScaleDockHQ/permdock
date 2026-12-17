import { describe, expect, it } from "vitest";

import { pd171 } from "../../src/cli/doctor/approval-exempt.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  defineRoles,
  getPermDock,
  memoryApprovalPolicySource,
  readable,
  resource,
  role,
  transitions,
} from "../../src/index.ts";

const permissions = definePermissions({
  rental: resource({
    ...readable(),
    actions: {
      read: { readOnly: true },
      ...transitions({
        checkOut: { from: ["reserved"], class: "post" },
        autoCheckIn: { from: ["out"], class: "post" },
      }),
    },
  }),
});

const roles = defineRoles({ planner: {}, approver: {} });

const policy = definePolicy(permissions, {
  subject: (u: {
    readonly id: string;
    readonly kind?: "user" | "service";
    readonly roles: readonly string[];
    readonly actor?: { readonly kind: string; readonly id: string };
  }) => ({ id: u.id, kind: u.kind, roles: u.roles, actor: u.actor }),
  roles: [
    role(roles.planner, [
      allow(permissions.rental.checkOut),
      allow(permissions.rental.autoCheckIn, { exempt: ["agents-propose"] }),
    ]),
    role(roles.approver, [allow(permissions.rental.read)]),
  ],
  approvalPolicies: [
    {
      name: "agents-propose",
      classes: ["post", "transfer"],
      effects: ["spend", "send", "delete"],
      actors: ["ai-sdk", "mcp-client", "automation"],
      principals: ["service"],
      approval: { by: roles.approver, mode: "confirm" },
    },
  ],
});

describe("policy approvalPolicies, principals, classes, exempt, and trace", () => {
  it("requires confirmation for matching classes and actors or service principals without an operation", async () => {
    const row = { id: "r1" };

    // Human user without agent actor: granted directly
    const human = await getPermDock(policy, {
      id: "u1",
      kind: "user",
      roles: ["planner"],
    });
    expect(human.decide(permissions.rental.checkOut, row).outcome).toBe(
      "granted",
    );

    // AI SDK actor calling a `class: "post"` permission without an operation: approval-required
    const agent = await getPermDock(
      policy,
      { id: "u1", kind: "user", roles: ["planner"] },
      {
        actor: { kind: "ai-sdk", id: "bot-1" },
        delegation: { scopes: [permissions.rental.checkOut.scope] },
      },
    );
    const agentDecision = agent.explain(permissions.rental.checkOut, row);
    expect(agentDecision.outcome).toBe("approval-required");
    expect(agentDecision.trace?.approvalPolicies).toStrictEqual([
      "agents-propose",
    ]);

    // API-key service principal (no actor) calling a `class: "post"` permission: approval-required
    const svc = await getPermDock(policy, {
      id: "svc-1",
      kind: "service",
      roles: ["planner"],
    });
    const svcDecision = svc.explain(permissions.rental.checkOut, row);
    expect(svcDecision.outcome).toBe("approval-required");
    expect(svcDecision.trace?.approvalPolicies).toStrictEqual([
      "agents-propose",
    ]);
  });

  it("honours grant exempt for code policies only, never for data ApprovalPolicySource entries", async () => {
    const row = { id: "r1" };

    // Exempt grant runs unattended for a service principal against the code policy
    const svc = await getPermDock(policy, {
      id: "svc-1",
      kind: "service",
      roles: ["planner"],
    });
    expect(svc.decide(permissions.rental.autoCheckIn, row).outcome).toBe(
      "granted",
    );

    // Data-driven ApprovalPolicySource with the same name is NOT exempted by grant.exempt
    const svcWithData = await getPermDock(
      policy,
      { id: "svc-1", kind: "service", roles: ["planner"] },
      {
        approvalPolicies: memoryApprovalPolicySource([
          {
            name: "agents-propose",
            classes: ["post"],
            principals: ["service"],
            approval: { by: roles.approver, mode: "confirm" },
          },
        ]),
      },
    );
    const decision = svcWithData.explain(permissions.rental.autoCheckIn, row);
    expect(decision.outcome).toBe("approval-required");
    expect(decision.trace?.approvalPolicies).toStrictEqual(["agents-propose"]);
  });

  it("rejects grants that exempt an undeclared approval policy", () => {
    expect(() =>
      definePolicy(permissions, {
        subject: () => null,
        roles: [
          role(roles.planner, [
            allow(permissions.rental.checkOut, { exempt: ["nonexistent"] }),
          ]),
        ],
      }),
    ).toThrow(/unknown approval policy 'nonexistent'/u);
  });

  it("lists exempt grants in doctor PD171", async () => {
    const findings = await pd171({
      cwd: process.cwd(),
      config: { policy: "policy.ts" },
      policy: () => Promise.resolve(policy),
    });
    expect(findings.map((f) => f.code)).toStrictEqual(["PD171"]);
    expect(findings[0]?.message).toContain("agents-propose");
  });
});
