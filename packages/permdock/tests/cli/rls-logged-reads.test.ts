import { describe, expect, it } from "vitest";

import type { DoctorFiles } from "../../src/cli/shared/doctor-types.ts";
import type { PermDockConfig } from "../../src/cli/types.ts";
import type { Policy } from "../../src/index.ts";

import { pd160 } from "../../src/cli/doctor/managed-tenants.ts";
import { buildContext } from "../../src/cli/rls/generate-context.ts";
import {
  generateOptions,
  isRefusal,
} from "../../src/cli/rls/generate-options.ts";
import { generateSql } from "../../src/cli/rls/generate-sql.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";

const permissions = definePermissions({
  care_plan: resource({
    actions: ["read", "update"],
    relations: { org: { field: "org_id", memberOf: "org" } },
    audit: { reads: "logged", purposes: ["treatment", "billing"] },
  }),
  note: resource({
    actions: ["read"],
    relations: { org: { field: "org_id", memberOf: "org" } },
  }),
});

function policyWith(
  grants: Parameters<typeof role>[1],
): Policy<typeof permissions> {
  return definePolicy(permissions, {
    scopes: { org: { key: "org_id" } },
    roles: [role("nurse", grants, { on: "org" })],
    subject: () => null,
  });
}

const config: PermDockConfig = {
  permissions: "./permissions.ts",
  policy: "./policy.ts",
  rls: { out: "rls.sql", tables: { care_plan: "care_plans" } },
};

function render(
  policy: Policy,
  rls: NonNullable<PermDockConfig["rls"]> = config.rls ?? {},
): { readonly text: string; readonly warnings: readonly string[] } {
  const input = {
    cwd: "/repo",
    config: { ...config, rls },
    target: "sql" as const,
    dialect: "supabase" as const,
    authorize: "database" as const,
    rbac: false,
    check: false,
    skipClosures: false,
    inlineFunctions: false,
    io: { stdout: () => {}, stderr: () => {} },
    write: false,
  };
  const options = generateOptions(input);
  if (isRefusal(options)) {
    throw new Error(options.refusal);
  }
  const built = buildContext(input, policy, options);
  if (isRefusal(built)) {
    throw new Error(built.refusal);
  }
  const warnings: string[] = [];
  const generated = generateSql(input, policy, options, built, warnings);
  if (isRefusal(generated)) {
    throw new Error(generated.refusal);
  }
  return { text: generated.text, warnings };
}

describe("RLS for a resource that logs reads", () => {
  const policy = policyWith([
    allow(permissions.care_plan.read, { purpose: ["treatment"] }),
    allow(permissions.care_plan.update),
    allow(permissions.note.read),
  ]);

  it("writes no select policy on its table, keeps the other commands, and reads through the definer function", () => {
    const { text, warnings } = render(policy);
    expect(text).not.toMatch(
      /on "public"\."care_plans"\s+as permissive\s+for select/u,
    );
    expect(text).toMatch(
      /on "public"\."care_plans"\s+as permissive\s+for update/u,
    );
    expect(text).toMatch(/on "public"\."note"\s+as permissive\s+for select/u);
    expect(text).toContain(
      "permdock_read_care_plan(p_permission text, p_ids uuid[], p_purpose text)",
    );
    expect(text).toContain('returns setof "public"."care_plans"');
    expect(text).toContain(
      'revoke select on table "public"."care_plans" from anon, authenticated;',
    );
    expect(text).toContain("permitted_care_plan_rows(p_permission text)");
    expect(text).not.toMatch(/service_role/iu);
    expect(warnings).toContain(
      "care_plan logs reads: no select policy is written; read it with rpc('permdock_read_care_plan') (POST)",
    );
  });

  it("compiles a purpose-bound read only into the branch the read function enables", () => {
    const { text } = render(policy);
    expect(text).toContain(
      "(select current_setting('permdock.purpose', true)) = any(array['treatment']::text[])",
    );
  });

  it("keeps purpose non-portable outside a logged read", () => {
    expect(() =>
      render(
        policyWith([allow(permissions.note.read, { purpose: ["treatment"] })]),
      ),
    ).toThrow("is not portable");
    expect(() =>
      render(
        policyWith([
          allow(permissions.care_plan.update, { purpose: ["treatment"] }),
        ]),
      ),
    ).toThrow("is not portable");
  });

  it("writes no storage.objects select policy for a bucket a logged resource reads", () => {
    const { text, warnings } = render(policy, {
      ...config.rls,
      storage: {
        buckets: {
          care: {
            scope: "org",
            read: permissions.care_plan.read,
            write: permissions.care_plan.update,
          },
        },
      },
    });
    expect(text).not.toMatch(
      /on "storage"\."objects"\s+as permissive\s+for select/u,
    );
    expect(text).toMatch(
      /on "storage"\."objects"\s+as permissive\s+for insert/u,
    );
    expect(warnings).toContain(
      "rls.storage.buckets['care'].read names care_plan, which logs reads: no select policy on storage.objects is written, so download its objects through a signed URL your server mints after rpc('permdock_read_care_plan')",
    );
  });

  it("refuses a malformed rls.readAudit", () => {
    expect(() =>
      render(policy, { ...config.rls, readAudit: { retain: "forever" } }),
    ).toThrow("rls.readAudit.retain must be an interval");
    expect(() =>
      render(policy, {
        ...config.rls,
        // SAFETY: the test passes an unknown key on purpose.
        readAudit: { reviewers: "x" } as never,
      }),
    ).toThrow("rls.readAudit.reviewers is not an option");
  });
});

function memoryFiles(entries: Readonly<Record<string, string>>): DoctorFiles {
  return {
    exists: (path) => path in entries,
    read: (path) => entries[path] ?? "",
    list: () => [],
    isDirectory: () => false,
  };
}

describe("PD162: a select policy on a resource that logs reads", () => {
  const policy = policyWith([allow(permissions.care_plan.read)]);

  it("flags a client select policy a migration adds, and clears it when a later migration drops it", async () => {
    const sql = `
create policy care_plans_open on public.care_plans for select to authenticated using (true);
create policy care_plans_staff on public.care_plans for all to authenticated using (true);
create policy care_plans_insert on public.care_plans for insert to authenticated with check (true);
create policy notes_read on public.note for select to authenticated using (true);
`;
    const findings = await pd160({
      cwd: "/repo",
      config,
      policy: () => Promise.resolve(policy),
      files: memoryFiles({ "/repo/rls.sql": sql }),
    });
    expect(
      findings.map((finding) => [finding.code, finding.target]),
    ).toStrictEqual([
      ["PD162", "public.care_plans:care_plans_open"],
      ["PD162", "public.care_plans:care_plans_staff"],
    ]);
    const dropped = await pd160({
      cwd: "/repo",
      config,
      policy: () => Promise.resolve(policy),
      files: memoryFiles({
        "/repo/rls.sql": `${sql}\ndrop policy care_plans_open on public.care_plans;\ndrop policy care_plans_staff on public.care_plans;`,
      }),
    });
    expect(dropped).toStrictEqual([]);
  });
});
