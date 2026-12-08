import { afterEach, describe, expect, it } from "vitest";

import { keyHolders } from "../../src/cli/rls/key-reasons.ts";
import { rlsReport, runRlsReport } from "../../src/cli/rls/report.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  deny,
  principal,
  resource,
  role,
} from "../../src/index.ts";
import { project, removeProjects } from "./doctor-kit.ts";

const MIGRATION = "supabase/migrations/20260101000000_init.sql";

const permissions = definePermissions({
  order: resource({
    actions: ["read", "update"],
    relations: { org: { field: "orgId", memberOf: "organization" } },
  }),
});
const { order } = permissions;
const policy = definePolicy(permissions, {
  subject: () => null,
  scopes: { organization: { key: "orgId" } },
  roles: [
    role("member", [allow(order.read)], { on: "organization" }),
    role(
      "editor",
      [
        allow(order.read),
        allow(order.update, { where: { ownerId: principal.id } }),
      ],
      { on: "organization" },
    ),
    role("auditor", [deny(order.update)], { on: "organization" }),
  ],
});

describe("rls report grant key holders", () => {
  afterEach(removeProjects);

  describe(keyHolders, () => {
    it("names the roles that hold each grant key, with the scope and any deny", () => {
      const cwd = project({});
      const holders = keyHolders({}, policy, cwd);
      expect(holders.get("order.read")).toStrictEqual([
        "editor on organization",
        "member on organization",
      ]);
      const update = [...holders]
        .filter(([key]) => key.startsWith("order.update"))
        .flatMap(([, roles]) => roles);
      expect(update).toContain("editor on organization");
      expect(update).toContain("auditor on organization (deny)");
    });
  });

  describe(rlsReport, () => {
    it("lists what each key the policies check means, and says when no role holds one", async () => {
      const cwd = project({
        [MIGRATION]: [
          `create policy orders_read on public.orders for select to authenticated using (org_id in (select permdock.permitted_organization_ids('order.read')) or org_id in (select permdock.permitted_organization_ids('order.export')));`,
        ].join("\n"),
      });
      const holders = new Map([
        ["order.read", ["editor on organization", "member on organization"]],
      ]);
      const report = await rlsReport({ cwd, config: {}, keyHolders: holders });
      expect(report.keyHolders).toStrictEqual([
        { key: "order.export", roles: [] },
        {
          key: "order.read",
          roles: ["editor on organization", "member on organization"],
        },
      ]);
      const result = await runRlsReport({
        cwd,
        config: {},
        keyHolders: holders,
      });
      expect(result.output).toContain(
        "grant keys:\n  order.export: no role in the policy holds it\n  order.read: editor on organization, member on organization",
      );
    });

    it("leaves the key list out without a policy", async () => {
      const cwd = project({
        [MIGRATION]: `create policy notes_read on public.notes for select to authenticated using (true);`,
      });
      const report = await rlsReport({ cwd, config: {} });
      expect(report.keyHolders).toBeUndefined();
    });
  });
});
