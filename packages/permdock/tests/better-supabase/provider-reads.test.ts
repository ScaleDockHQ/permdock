import { testAuthorizationProvider } from "better-supabase/testing";
import { describe, expect, it } from "vitest";

import type { SupabaseManifest } from "../../src/supabase/manifest.ts";

import { authorizationProvider } from "../../src/better-supabase/index.ts";
import { betterSupabaseManifest } from "../../src/testing/fixtures/index.ts";

const withRls = (rls: Partial<SupabaseManifest["rls"]>): SupabaseManifest => ({
  ...betterSupabaseManifest,
  rls: { ...betterSupabaseManifest.rls, ...rls },
});

/** The problems `readLogged` adds, without the fixture's own. */
const loggedProblems = (problems: readonly string[] | undefined) =>
  (problems ?? []).filter((problem) => problem.includes(" logs reads "));

describe("provider reads and writes", () => {
  it("maps rls.fieldWrites and rls.fieldViews by table", async () => {
    const provider = authorizationProvider({
      manifest: withRls({
        fieldWrites: [{ table: "public.invoices", columns: ["total"] }],
        fieldViews: [
          { table: "public.employees", view: "public.employees_visible" },
        ],
      }),
    });
    expect(provider.fieldWrites).toStrictEqual({
      "public.invoices": { columns: ["total"], hint: "field-not-writable" },
    });
    expect(provider.fieldViews).toStrictEqual({
      "public.employees": { view: "public.employees_visible" },
    });
    await expect(testAuthorizationProvider(provider)).resolves.toBeDefined();
  });

  it("maps a logged resource with one read permission to readLogged", async () => {
    const provider = authorizationProvider({
      manifest: withRls({
        loggedReads: [
          {
            table: "public.care_records",
            resource: "care_record",
            function: "permdock.permdock_read_care_record",
            permissions: ["care_record.read"],
          },
        ],
      }),
    });
    expect(provider.readLogged).toStrictEqual({
      "public.care_records": {
        function: "permdock.permdock_read_care_record",
        permission: "care_record.read",
      },
    });
    expect(loggedProblems(provider.problems)).toStrictEqual([]);
    await expect(testAuthorizationProvider(provider)).resolves.toBeDefined();
  });

  it("leaves out a logged resource without exactly one read permission", () => {
    const provider = authorizationProvider({
      manifest: withRls({
        loggedReads: [
          {
            table: "public.care_records",
            resource: "care_record",
            function: "permdock.permdock_read_care_record",
            permissions: ["care_record.read", "care_record.readAll"],
          },
          {
            table: "public.notes",
            resource: "note",
            function: "permdock.permdock_read_note",
            permissions: [],
          },
        ],
      }),
    });
    expect(provider).not.toHaveProperty("readLogged");
    expect(loggedProblems(provider.problems)).toStrictEqual([
      "care_record logs reads and has the read permissions care_record.read, care_record.readAll; readLogged takes one, so public.care_records is left out and better-supabase does not route its reads through permdock.permdock_read_care_record.",
      "note logs reads and has no read permission; readLogged takes one, so public.notes is left out and better-supabase does not route its reads through permdock.permdock_read_note.",
    ]);
  });

  it("emits none of them for a manifest without the entries", () => {
    const provider = authorizationProvider({
      manifest: betterSupabaseManifest,
    });
    expect(provider).not.toHaveProperty("fieldWrites");
    expect(provider).not.toHaveProperty("fieldViews");
    expect(provider).not.toHaveProperty("readLogged");
    expect(provider.functions).not.toHaveProperty("tenantsWithPlan");
  });

  it("fills tenantsWithPlan from rls.plans", async () => {
    const provider = authorizationProvider({
      manifest: withRls({
        plans: {
          table: "public.subscriptions",
          tenant: "organization_id",
          plan: "plan",
          function: "tenants_with_plan",
        },
      }),
    });
    expect(provider.functions.tenantsWithPlan).toBe(
      "permdock.tenants_with_plan({plan})",
    );
    expect(provider.requires).toContainEqual({
      function: "permdock.tenants_with_plan",
      args: "text",
      role: "authenticated",
    });
    await expect(testAuthorizationProvider(provider)).resolves.toBeDefined();
  });
});
