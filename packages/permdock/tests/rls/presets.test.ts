import { afterAll, describe, expect, it } from "vitest";

import type { DoctorReport } from "../../src/cli/doctor/doctor.ts";
import type { RlsPolicy } from "../../src/rls/index.ts";
import type { Database } from "./fixtures.ts";

import { runDoctor } from "../../src/cli/doctor/doctor.ts";
import {
  ownerOnly,
  publicReadTenantWrite,
  rlsPolicies,
  softDeleteTenant,
  storageTenantFolder,
  tenantMember,
  tenantRole,
} from "../../src/rls/index.ts";
import { NOW, project, quietIo, removeProjects } from "../cli/doctor-kit.ts";
import { permissions } from "./fixtures.ts";

const { invoice, document } = permissions;

function shape(
  policies: readonly RlsPolicy[],
): readonly (readonly [string, string, string, string, string])[] {
  return policies.map((policy) => [
    policy.name,
    policy.command,
    policy.to.join(","),
    policy.using ?? "",
    policy.check ?? "",
  ]);
}

const TENANT = `"organization_id" = any(array(select "permdock".permitted_organization_ids('KEY')))`;
const tenant = (key: string): string => TENANT.replace("KEY", key);

describe("rls presets", () => {
  afterAll(removeProjects);

  const rls = rlsPolicies<Database>({ scope: "organization" });

  it("ownerOnly gives each command the rows the user's id is in", () => {
    const owner = `"user_id" = (select auth.uid())`;
    expect(
      shape(ownerOnly(rls, "public.notes", { column: "user_id" })),
    ).toStrictEqual([
      ["notes_select_owner", "select", "authenticated", owner, ""],
      ["notes_insert_owner", "insert", "authenticated", "", owner],
      ["notes_update_owner", "update", "authenticated", owner, owner],
      ["notes_delete_owner", "delete", "authenticated", owner, ""],
    ]);
    expect(
      ownerOnly(rls, "public.notes", {
        column: "user_id",
        commands: ["select"],
        name: "own_notes",
      }).map((policy) => policy.name),
    ).toStrictEqual(["own_notes_select_owner"]);
  });

  it("tenantMember lets any member of the row's tenant through", () => {
    const member = `"organization_id" = any(array(select "permdock".member_organization_ids()))`;
    expect(
      shape(
        tenantMember(rls, "public.invoices", {
          column: "organization_id",
          commands: ["select", "update"],
        }),
      ),
    ).toStrictEqual([
      ["invoices_select_member", "select", "authenticated", member, ""],
      ["invoices_update_member", "update", "authenticated", member, member],
    ]);
  });

  it("tenantRole writes one policy per command that has a permission", () => {
    expect(
      shape(
        tenantRole(rls, "public.invoices", {
          column: "organization_id",
          permissions: { select: invoice.read, delete: invoice.delete },
        }),
      ),
    ).toStrictEqual([
      [
        "invoices_select",
        "select",
        "authenticated",
        tenant("invoice.read"),
        "",
      ],
      [
        "invoices_delete",
        "delete",
        "authenticated",
        tenant("invoice.delete"),
        "",
      ],
    ]);
    expect(() =>
      tenantRole(rls, "public.invoices", {
        column: "organization_id",
        permissions: {},
      }),
    ).toThrow(/needs a permission/u);
  });

  it("publicReadTenantWrite reads for anyone and writes per tenant", () => {
    expect(
      shape(
        publicReadTenantWrite(rls, "public.invoices", {
          column: "organization_id",
          permissions: { insert: invoice.create, update: invoice.update },
        }),
      ),
    ).toStrictEqual([
      ["invoices_select_public", "select", "anon,authenticated", "true", ""],
      [
        "invoices_insert",
        "insert",
        "authenticated",
        "",
        tenant("invoice.create"),
      ],
      [
        "invoices_update",
        "update",
        "authenticated",
        tenant("invoice.update"),
        tenant("invoice.update"),
      ],
    ]);
  });

  it("softDeleteTenant hides deleted rows from readers, lets the updater set deleted_at and writes no delete", () => {
    const live = (key: string): string =>
      `(${tenant(key)}) and ("deleted_at" is null)`;
    expect(
      shape(
        softDeleteTenant(rls, "public.invoices", {
          column: "organization_id",
          permissions: {
            select: invoice.read,
            insert: invoice.create,
            update: invoice.update,
          },
        }),
      ),
    ).toStrictEqual([
      [
        "invoices_select",
        "select",
        "authenticated",
        `(${tenant("invoice.read")}) and (("deleted_at" is null) or (${tenant("invoice.update")}))`,
        "",
      ],
      [
        "invoices_insert",
        "insert",
        "authenticated",
        "",
        live("invoice.create"),
      ],
      [
        "invoices_update",
        "update",
        "authenticated",
        tenant("invoice.update"),
        tenant("invoice.update"),
      ],
    ]);
    expect(
      softDeleteTenant(rls, "public.invoices", {
        column: "organization_id",
        permissions: { select: invoice.read },
      })[0]?.using,
    ).toBe(live("invoice.read"));
  });

  it("storageTenantFolder keys objects on the first path segment, never storage.foldername", () => {
    const policies = storageTenantFolder(rls, {
      bucket: "it's-docs",
      permissions: { select: document.read, insert: document.create },
    });
    const folder = `("bucket_id" = 'it''s-docs') and (split_part("name", '/', 1) = any(array(select i::text from "permdock".permitted_organization_ids('KEY') i)))`;
    expect(shape(policies)).toStrictEqual([
      [
        "it's-docs_objects_select",
        "select",
        "authenticated",
        folder.replace("KEY", "document.read"),
        "",
      ],
      [
        "it's-docs_objects_insert",
        "insert",
        "authenticated",
        "",
        folder.replace("KEY", "document.create"),
      ],
    ]);
    expect(policies[0]?.sql).toContain(
      `create policy "it's-docs_objects_select" on "storage"."objects"`,
    );
    expect(policies.map((policy) => policy.sql).join("\n")).not.toContain(
      "foldername",
    );
    const arrays = storageTenantFolder(
      rlsPolicies({ idSet: "id-array", scope: "organization" }),
      { bucket: "docs", permissions: { delete: document.delete } },
    );
    expect(arrays[0]?.using).toBe(
      `("bucket_id" = 'docs') and (split_part("name", '/', 1) = any((select "permdock".permitted_organization_id_array('document.delete'))::text[]))`,
    );
  });

  it("writes SQL that permdock doctor reports nothing on", async () => {
    const policies = [
      ...ownerOnly(rls, "public.notes", { column: "user_id" }),
      ...softDeleteTenant(rls, "public.invoices", {
        column: "organization_id",
        permissions: {
          select: invoice.read,
          insert: invoice.create,
          update: invoice.update,
        },
      }),
      ...tenantMember(rlsPolicies({ scope: "organization" }), "public.tags", {
        column: "organization_id",
      }),
      ...publicReadTenantWrite(
        rlsPolicies({ scope: "organization", idSet: "id-array" }),
        "public.pages",
        {
          column: "organization_id",
          permissions: {
            insert: document.create,
            update: document.update,
            delete: document.delete,
          },
        },
      ),
      ...tenantRole(
        rlsPolicies({ scope: "organization", user: "permdock" }),
        "public.files",
        {
          column: "organization_id",
          permissions: { select: document.read, update: document.update },
        },
      ),
      ...storageTenantFolder(rls, {
        bucket: "documents",
        permissions: {
          select: document.read,
          insert: document.create,
          update: document.update,
          delete: document.delete,
        },
      }),
      rls.policy("public.invoices", {
        name: "invoices_delete_drafts",
        command: "delete",
        using: (row) =>
          row.and(
            row.permitted("organization_id", invoice.delete, { grant: 2 }),
            row.oneOf("status", ["draft"]),
            row.not(row.eq("locked", true)),
          ),
      }),
    ];
    const tables = ["notes", "invoices", "tags", "pages", "files"]
      .map(
        (table) => `create table public.${table} (
  id uuid primary key,
  organization_id uuid not null,
  user_id uuid not null,
  status text not null default 'draft',
  locked boolean not null default false,
  deleted_at timestamptz
);
create index on public.${table} (organization_id);
alter table public.${table} enable row level security;`,
      )
      .join("\n");
    const file = "supabase/migrations/20260101000000_builder.sql";
    const control = "supabase/migrations/20260101000001_control.sql";
    const cwd = project({
      "supabase/config.toml": '[api]\nschemas = ["public"]\n',
      [file]: `${tables}\n\n${rls.sql(policies)}`,
      [control]: `create policy notes_by_hand on public.notes for update to authenticated
  using (user_id = auth.uid());`,
    });
    const result = await runDoctor({
      cwd,
      config: {},
      only: [],
      json: true,
      fix: false,
      strict: true,
      color: false,
      now: NOW,
      io: quietIo,
    });
    // SAFETY: the --json report runDoctor prints.
    const report = JSON.parse(result.output) as DoctorReport;
    const about = (name: string): readonly string[] =>
      report.findings
        .filter(
          (finding) =>
            finding.message.includes(name) || finding.target.includes(name),
        )
        .map((finding) => finding.code);
    expect(about(control)).toStrictEqual(
      expect.arrayContaining(["PD051", "PD052"]),
    );
    expect(about(file)).toStrictEqual([]);
    expect(policies).toHaveLength(22);
  });
});
