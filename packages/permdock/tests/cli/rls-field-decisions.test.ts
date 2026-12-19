import { PGlite } from "@electric-sql/pglite";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import { authorizationProvider } from "../../src/better-supabase/index.ts";
import { fieldViews, fieldViewsSql } from "../../src/cli/rls/fields.ts";
import {
  generateOptions,
  isRefusal,
} from "../../src/cli/rls/generate-options.ts";
import { providerEntries } from "../../src/cli/rls/provider-entries.ts";
import { compileGrants } from "../../src/cli/sql/compile.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";
import { parseSupabaseManifest } from "../../src/supabase/manifest.ts";
import { betterSupabaseManifest } from "../../src/testing/fixtures/index.ts";

function buildPolicy(casing: "snake" | "camel") {
  if (casing === "snake") {
    const schema = z.object({
      id: z.string(),
      full_name: z.string(),
      annual_salary: z.number().nullable(),
      private_notes: z.string().nullable(),
    });
    const permissions = definePermissions({
      employee: resource(schema, { id: "id", actions: ["read", "update"] }),
    });
    const staff = role("staff", [
      allow(permissions.employee.read, { fields: ["id", "full_name"] }),
      allow(permissions.employee.update, { fields: ["id", "full_name"] }),
    ]);
    const hr = role("hr", [
      allow(permissions.employee.read),
      allow(permissions.employee.update, {
        fields: ["id", "full_name", "annual_salary"],
      }),
    ]);
    const policy = definePolicy(permissions, {
      roles: [staff, hr],
      subject: (
        user: { readonly id: string; readonly roles: readonly string[] } | null,
      ) => (user === null ? null : { id: user.id, roles: user.roles }),
    });
    return { policy, salaryField: "annual_salary" as const };
  }

  const schema = z.object({
    id: z.string(),
    fullName: z.string(),
    annualSalary: z.number().nullable(),
    privateNotes: z.string().nullable(),
  });
  const permissions = definePermissions({
    employee: resource(schema, { id: "id", actions: ["read", "update"] }),
  });
  const staff = role("staff", [
    allow(permissions.employee.read, { fields: ["id", "fullName"] }),
    allow(permissions.employee.update, { fields: ["id", "fullName"] }),
  ]);
  const hr = role("hr", [
    allow(permissions.employee.read),
    allow(permissions.employee.update, {
      fields: ["id", "fullName", "annualSalary"],
    }),
  ]);
  const policy = definePolicy(permissions, {
    roles: [staff, hr],
    subject: (
      user: { readonly id: string; readonly roles: readonly string[] } | null,
    ) => (user === null ? null : { id: user.id, roles: user.roles }),
  });
  return { policy, salaryField: "annualSalary" as const };
}

describe("opt-in row-level field decisions (fieldsColumn)", () => {
  it("omits fieldsColumn from view SQL, manifest entries, and authorizationProvider by default", () => {
    const { policy } = buildPolicy("snake");
    const entries = providerEntries(
      {
        rls: {
          dialect: "supabase",
          authorize: "jwt",
          fields: "views",
          tables: { employee: "public.employees" },
        },
      },
      policy,
      process.cwd(),
    );

    expect(entries.fieldViews).toStrictEqual([
      { table: "public.employees", view: "public.employees_visible" },
    ]);
    expect(entries.fieldViews?.[0]).not.toHaveProperty("fieldsColumn");

    const manifest = parseSupabaseManifest({
      ...betterSupabaseManifest,
      rls: { ...betterSupabaseManifest.rls, fieldViews: entries.fieldViews },
    });
    const provider = authorizationProvider({ manifest });
    expect(provider.fieldViews).toStrictEqual({
      "public.employees": { view: "public.employees_visible" },
    });
    expect(provider.fieldViews?.["public.employees"]).not.toHaveProperty(
      "fieldsColumn",
    );
  });

  it("populates fieldsColumn in manifest and authorizationProvider only when opted in", () => {
    const { policy } = buildPolicy("snake");
    const defaultColEntries = providerEntries(
      {
        rls: {
          dialect: "supabase",
          authorize: "jwt",
          fields: "views",
          fieldsColumn: true,
          tables: { employee: "public.employees" },
        },
      },
      policy,
      process.cwd(),
    );

    expect(defaultColEntries.fieldViews).toStrictEqual([
      {
        table: "public.employees",
        view: "public.employees_visible",
        fieldsColumn: "permdock_fields",
      },
    ]);

    const customColEntries = providerEntries(
      {
        rls: {
          dialect: "supabase",
          authorize: "jwt",
          fields: "views",
          fieldsColumn: "field_decisions",
          tables: { employee: "public.employees" },
        },
      },
      policy,
      process.cwd(),
    );

    expect(customColEntries.fieldViews).toStrictEqual([
      {
        table: "public.employees",
        view: "public.employees_visible",
        fieldsColumn: "field_decisions",
      },
    ]);

    const manifest = parseSupabaseManifest({
      ...betterSupabaseManifest,
      rls: {
        ...betterSupabaseManifest.rls,
        fieldViews: customColEntries.fieldViews,
      },
    });
    const provider = authorizationProvider({ manifest });
    expect(provider.fieldViews).toStrictEqual({
      "public.employees": {
        view: "public.employees_visible",
        fieldsColumn: "field_decisions",
      },
    });
  });

  it("refuses fieldsColumn when rls.fields is not enabled", () => {
    const result = generateOptions({
      cwd: process.cwd(),
      config: { rls: { fieldsColumn: true } },
      target: "sql",
      dialect: "supabase",
      rbac: false,
      check: false,
      skipClosures: true,
      inlineFunctions: false,
      io: { stdout: () => undefined, stderr: () => undefined },
    });
    expect(isRefusal(result)).toBe(true);
    if (isRefusal(result)) {
      expect(result.refusal).toContain("rls.fieldsColumn");
    }
  });

  it("emits companion fallback coalesce when revokeColumns and fieldsColumn are both enabled", () => {
    const { policy } = buildPolicy("snake");
    const ctx = {
      dialect: "supabase" as const,
      authorize: "jwt" as const,
      schema: "public",
      tenantClaim: "tenant_id",
      gucPrefix: "app",
      scopes: [],
    };
    const compiled = compileGrants(
      policy,
      ctx,
      { employee: "public.employees" },
      [],
      true,
    );
    const views = fieldViews(
      policy,
      ctx,
      compiled.branches,
      { revokeColumns: true, fieldsColumn: true },
      [],
    );
    const sql = fieldViewsSql(views);
    expect(sql).toContain('as "permdock_fields"');
    expect(sql).toContain('coalesce(f."permdock_fields"');
  });

  it.each(["snake", "camel"] as const)(
    "distinguishes masked nulls from actual nulls in Postgres for %s casing",
    async (casing) => {
      const { policy, salaryField } = buildPolicy(casing);
      const notesField = casing === "snake" ? "private_notes" : "privateNotes";
      const nameField = casing === "snake" ? "full_name" : "fullName";

      const ctx = {
        dialect: "guc" as const,
        authorize: "jwt" as const,
        schema: "public",
        tenantClaim: "tenant_id",
        gucPrefix: "app",
        scopes: [],
        fields: "views" as const,
      };
      const compiled = compileGrants(
        policy,
        ctx,
        { employee: "public.employees" },
        [],
        true,
      );
      const views = fieldViews(
        policy,
        ctx,
        compiled.branches,
        { revokeColumns: false, fieldsColumn: true },
        [],
      );
      expect(views).toHaveLength(1);
      expect(views[0]?.fieldsColumn).toBe("permdock_fields");

      const sql = fieldViewsSql(views);

      const grantRows = compiled.rolePermissions.map(
        (rp) =>
          `('${rp.role.replaceAll("'", "''")}', '${rp.grantKey.replaceAll("'", "''")}')`,
      );

      const db = new PGlite();
      try {
        await db.exec(`
          create role anon;
          create role authenticated;
          create table public.role_grants (role text not null, grant_key text not null);
          ${grantRows.length > 0 ? `insert into public.role_grants (role, grant_key) values ${grantRows.join(", ")};` : ""}
          create or replace function public.permdock_has(p_grant text)
          returns boolean
          language sql
          stable
          as $$
            select exists (
              select 1 from public.role_grants
              where role = current_setting('app.role', true)
                and grant_key = p_grant
            );
          $$;
          create table public.employees (
            id text primary key,
            "${nameField}" text not null,
            "${salaryField}" integer,
            "${notesField}" text
          );
          insert into public.employees (id, "${nameField}", "${salaryField}", "${notesField}")
          values
            ('e1', 'Alice', 120000, 'top secret'),
            ('e2', 'Bob', null, null);
        `);
        await db.exec(sql);

        // Staff caller: cannot read salary/notes -> masked null (read: false)
        await db.exec(`
          select set_config('app.user_id', 'u1', false);
          select set_config('app.role', 'staff', false);
        `);
        const staffRows = await db.query<
          Record<string, unknown> & {
            readonly permdock_fields: Record<
              string,
              { readonly read: boolean; readonly write: boolean }
            >;
          }
        >(`select * from public.employees_visible order by id`);

        expect(staffRows.rows).toHaveLength(2);
        const [staffE1] = staffRows.rows;
        if (staffE1 === undefined) {
          throw new Error("Expected staff row");
        }
        expect(staffE1[salaryField]).toBeNull();
        expect(staffE1[notesField]).toBeNull();
        // Masked null: read is false
        expect(staffE1.permdock_fields[salaryField]).toStrictEqual({
          read: false,
          write: false,
        });
        expect(staffE1.permdock_fields[notesField]).toStrictEqual({
          read: false,
          write: false,
        });
        expect(staffE1.permdock_fields[nameField]).toStrictEqual({
          read: true,
          write: true,
        });

        // HR caller: can read salary/notes and write salary (not notes)
        await db.exec(`
          select set_config('app.role', 'hr', false);
        `);
        const hrRows = await db.query<
          Record<string, unknown> & {
            readonly permdock_fields: Record<
              string,
              { readonly read: boolean; readonly write: boolean }
            >;
          }
        >(`select * from public.employees_visible order by id`);

        const [hrE1, hrE2] = hrRows.rows;
        if (hrE1 === undefined || hrE2 === undefined) {
          throw new Error("Expected two HR rows");
        }

        // e1 has non-null salary visible to HR
        expect(hrE1[salaryField]).toBe(120000);
        expect(hrE1.permdock_fields[salaryField]).toStrictEqual({
          read: true,
          write: true,
        });
        expect(hrE1.permdock_fields[notesField]).toStrictEqual({
          read: true,
          write: false,
        });

        // e2 has ACTUAL null salary in DB, and read is true -> actual null!
        expect(hrE2[salaryField]).toBeNull();
        expect(hrE2.permdock_fields[salaryField]).toStrictEqual({
          read: true,
          write: true,
        });
        expect(hrE2[notesField]).toBeNull();
        expect(hrE2.permdock_fields[notesField]).toStrictEqual({
          read: true,
          write: false,
        });
      } finally {
        await db.close();
      }
    },
  );
});
