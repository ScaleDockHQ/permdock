import { describe, expect, it } from "vitest";

import { explainApprovalPolicy } from "../../src/approvals/index.ts";
import {
  allow,
  anyOf,
  definePermissions,
  definePolicy,
  holder,
  manager,
  resource,
  role,
  user,
} from "../../src/index.ts";

const permissions = definePermissions({
  bill: resource({
    actions: ["pay", "approve"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  roles: [
    role(
      "clerk",
      [
        allow(permissions.bill.pay, {
          where: { amount: { lt: 1000 } },
          approval: { by: manager() },
        }),
        allow(permissions.bill.pay, {
          where: { amount: { gte: 1000 } },
          approval: {
            combine: "sequential",
            stages: [
              { by: holder(permissions.bill.approve) },
              { by: anyOf(user("cfo"), user("ceo")), quorum: 2 },
            ],
          },
        }),
      ],
      { on: "tenant" },
    ),
  ],
  subject: (person: { readonly id: string } | null) =>
    person === null ? null : { id: person.id },
});

describe(explainApprovalPolicy, () => {
  it("lists one band per approving grant, with approvers and conditions", async () => {
    const out = await explainApprovalPolicy({
      policy,
      permission: permissions.bill.pay,
    });
    expect(out.bands).toHaveLength(2);
    expect(out.bands[0]?.stages[0]?.approvers).toStrictEqual([
      { kind: "manager", levels: 1 },
    ]);
    expect(out.bands[0]?.stages[0]?.complete).toBe(false);
    expect(out.bands[1]?.combine).toBe("sequential");
    expect(out.bands[1]?.where).toBeDefined();
    expect(out.findings).toStrictEqual([]);
  });

  it("resolves eligible approvers and reports a band with nobody above the limit", async () => {
    const out = await explainApprovalPolicy({
      policy,
      permission: permissions.bill.pay,
      resolver: { holders: () => [] },
    });
    expect(out.bands[1]?.stages[0]?.eligible).toStrictEqual([]);
    expect(out.bands[1]?.stages[1]?.eligible).toStrictEqual(["ceo", "cfo"]);
    expect(out.findings).toStrictEqual([
      { code: "no-eligible-approver", band: 1, stage: 0 },
    ]);
  });

  it("flags a quorum that the eligible approvers cannot reach", async () => {
    const out = await explainApprovalPolicy({
      policy,
      permission: permissions.bill.pay,
      resolver: { holders: () => ["a"] },
      entries: [
        { permission: "bill.pay", approval: { by: user("x"), quorum: 2 } },
      ],
    });
    expect(out.bands).toHaveLength(3);
    expect(out.bands[2]?.source).toBe("data");
    expect(out.findings).toContainEqual({
      code: "quorum-unreachable",
      band: 2,
      stage: 0,
      quorum: 2,
      eligible: 1,
    });
  });

  it("ignores data entries for another tenant", async () => {
    const out = await explainApprovalPolicy({
      policy,
      permission: permissions.bill.pay,
      tenant: "t1",
      entries: [{ tenant: "t2", approval: "human" }],
    });
    expect(out.bands).toHaveLength(2);
  });
});
