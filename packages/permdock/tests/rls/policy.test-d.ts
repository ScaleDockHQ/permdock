import { describe, expectTypeOf, it } from "vitest";

import type {
  RlsConditions,
  RlsPolicy,
  RlsRowOf,
  RlsTableName,
} from "../../src/rls/index.ts";
import type { Database } from "./fixtures.ts";

import { ownerOnly, rlsPolicies, tenantRole } from "../../src/rls/index.ts";
import { permissions } from "./fixtures.ts";

const rls = rlsPolicies<Database>();

const yes = (
  row: RlsConditions<RlsRowOf<Database, "public.notes">>,
): ReturnType<typeof row.always> => row.always();

describe("permdock/rls types", () => {
  it("names the tables of the database type", () => {
    expectTypeOf<RlsTableName<Database>>().toEqualTypeOf<
      "public.invoices" | "public.notes"
    >();
  });

  it("checks tables, columns and values against the database type", () => {
    expectTypeOf(
      rls.policy("public.invoices", {
        name: "p",
        command: "select",
        using: (row) =>
          row.and(
            row.eq("status", "draft"),
            row.gt("amount", 10),
            row.eq("locked", false),
            row.isNull("deleted_at"),
            row.oneOf("status", ["draft", "sent"]),
          ),
      }),
    ).toEqualTypeOf<RlsPolicy>();
    rls.policy(
      // @ts-expect-error not a table of the database
      "public.missing",
      { name: "p", command: "select", using: (row) => row.always() },
    );
    rls.policy("public.invoices", {
      name: "p",
      command: "select",
      // @ts-expect-error user_id is a column of notes, not invoices
      using: (row) => row.isUser("user_id"),
    });
    rls.policy("public.invoices", {
      name: "p",
      command: "select",
      // @ts-expect-error void is not a status
      using: (row) => row.eq("status", "void"),
    });
    rls.policy("public.invoices", {
      name: "p",
      command: "select",
      // @ts-expect-error amount is a number
      using: (row) => row.eq("amount", "10"),
    });
    rls.policy("public.invoices", {
      name: "p",
      command: "select",
      // @ts-expect-error null goes through isNull
      using: (row) => row.eq("deleted_at", null),
    });
  });

  it("takes the clauses each command reads", () => {
    // @ts-expect-error insert reads only check
    rls.policy("public.notes", {
      name: "p",
      command: "insert",
      using: yes,
      check: yes,
    });
    // @ts-expect-error update needs check as well
    rls.policy("public.notes", { name: "p", command: "update", using: yes });
    // @ts-expect-error select reads only using
    rls.policy("public.notes", {
      name: "p",
      command: "select",
      using: yes,
      check: yes,
    });
  });

  it("takes permission references and the table's own columns in presets", () => {
    ownerOnly(rls, "public.notes", { column: "user_id" });
    // @ts-expect-error notes has no organization_id
    ownerOnly(rls, "public.notes", { column: "organization_id" });
    tenantRole(rls, "public.invoices", {
      column: "organization_id",
      permissions: { select: permissions.invoice.read },
    });
    tenantRole(rls, "public.invoices", {
      column: "organization_id",
      // @ts-expect-error a permission is a reference, never a string key
      permissions: { select: "invoice.read" },
    });
  });

  it("accepts any schema.table and column without a database type", () => {
    const untyped = rlsPolicies();
    expectTypeOf(
      untyped.policy("app.anything", {
        name: "p",
        command: "select",
        using: (row) => row.eq("whatever", 1),
      }),
    ).toEqualTypeOf<RlsPolicy>();
  });
});
