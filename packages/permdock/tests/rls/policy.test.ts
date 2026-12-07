import { describe, expect, it } from "vitest";

import type {
  RlsCondition,
  RlsConditions,
  RlsPolicyInput,
} from "../../src/rls/index.ts";
import type { Database } from "./fixtures.ts";

import { rlsPolicies } from "../../src/rls/index.ts";
import { permissions } from "./fixtures.ts";

const { invoice } = permissions;

describe(rlsPolicies, () => {
  const rls = rlsPolicies<Database>();

  it("writes one policy in the layout rls generate uses, with the tenant set as an array", () => {
    const policy = rls.policy("public.invoices", {
      name: "invoices_update",
      command: "update",
      using: (row) =>
        row.and(
          row.permitted("organization_id", invoice.update),
          row.eq("status", "draft"),
        ),
      check: (row) => row.permitted("organization_id", invoice.update),
    });
    expect(policy.sql).toBe(
      [
        'create policy "invoices_update" on "public"."invoices"',
        "  as permissive",
        "  for update",
        "  to authenticated",
        `  using (("organization_id" = any(array(select "permdock".permitted_tenant_ids('invoice.update')))) and ("status" = 'draft'))`,
        `  with check ("organization_id" = any(array(select "permdock".permitted_tenant_ids('invoice.update'))))`,
      ].join("\n") + ";",
    );
    expect(policy).toMatchObject({
      name: "invoices_update",
      schema: "public",
      table: "invoices",
      command: "update",
      as: "permissive",
      to: ["authenticated"],
    });
    expect(Object.isFrozen(policy)).toBe(true);
    expect(JSON.parse(JSON.stringify(policy))).toStrictEqual({ ...policy });
  });

  it("never writes the in (select ...) tenant form, and writes the id-array helper on request", () => {
    const array = rlsPolicies<Database>({
      idSet: "id-array",
      scope: "organization",
      helpers: "authz",
    }).policy("public.invoices", {
      name: "invoices_select",
      command: "select",
      using: (row) =>
        row.permitted("organization_id", invoice.read, { grant: 2 }),
    });
    expect(array.using).toBe(
      `"organization_id" = any((select "authz".permitted_organization_id_array('invoice.read#2'))::uuid[])`,
    );
    expect(array.sql).not.toMatch(/\bin\s*\(\s*select/iu);
    // `any((select ...))` without the cast parses as `= any (subquery)`.
    expect(array.sql).not.toMatch(/any\(\(select[^)]*\)\)\)/iu);
    const bigint = rlsPolicies<Database>({
      idSet: "id-array",
      idType: "bigint",
      scope: "organization",
    }).policy("public.invoices", {
      name: "invoices_select",
      command: "select",
      using: (row) => row.permitted("organization_id", invoice.read),
    });
    expect(bigint.using).toBe(
      `"organization_id" = any((select "permdock".permitted_organization_id_array('invoice.read'))::bigint[])`,
    );
    expect(() =>
      rlsPolicies({ idSet: "id-array", idType: "uuid[]; drop table x" }),
    ).toThrow(/idType must be a type name/u);
  });

  it("wraps the user and the helpers in scalar subqueries", () => {
    const auth = rls.policy("public.notes", {
      name: "notes_select",
      command: "select",
      using: (row) =>
        row.or(
          row.isUser("user_id"),
          row.has(invoice.read),
          row.member("id", { scope: "team" }),
        ),
    });
    expect(auth.using).toBe(
      `("user_id" = (select auth.uid())) or ((select "permdock".permdock_has('invoice.read'))) or ("id" = any(array(select "permdock".member_team_ids())))`,
    );
    const permdock = rlsPolicies<Database>({ user: "permdock" }).policy(
      "public.notes",
      {
        name: "notes_select",
        command: "select",
        using: (row) => row.isUser("user_id"),
      },
    );
    expect(permdock.using).toBe(
      `"user_id" = (select "permdock".permdock_user_id())`,
    );
  });

  it("escapes every identifier and literal", () => {
    const untyped = rlsPolicies({ helpers: 'odd"schema' });
    const policy = untyped.policy("my\"schema.it's", {
      name: 'say "hi"',
      command: "select",
      to: ["authenticated", "Reader Role"],
      using: (row) =>
        row.and(
          row.eq('col"umn', "o'brien"),
          row.oneOf("n", [1, 2.5]),
          row.neq("flag", false),
          row.not(row.isNull("x")),
        ),
    });
    expect(policy.sql).toBe(
      [
        `create policy "say ""hi""" on "my""schema"."it's"`,
        "  as permissive",
        "  for select",
        `  to authenticated, "Reader Role"`,
        `  using (("col""umn" = 'o''brien') and ("n" in (1, 2.5)) and ("flag" <> false) and (not ("x" is null)))`,
      ].join("\n") + ";",
    );
    expect(
      untyped.policy("public.t", {
        name: "p",
        command: "select",
        using: (row) => row.permitted("org", invoice.read),
      }).using,
    ).toBe(
      `"org" = any(array(select "odd""schema".permitted_tenant_ids('invoice.read')))`,
    );
  });

  it("refuses null comparisons, empty lists, non-finite numbers and objects", () => {
    const untyped = rlsPolicies();
    const select = (
      using: (row: RlsConditions<Record<string, unknown>>) => RlsCondition,
    ): unknown =>
      untyped.policy("public.t", { name: "p", command: "select", using });
    // SAFETY: a caller without types can pass null, as an untyped JS caller would.
    const asValue = (value: unknown): string => value as string;
    expect(() => select((row) => row.eq("a", asValue(null)))).toThrow(
      /isNull or isNotNull/u,
    );
    expect(() => select((row) => row.oneOf("a", []))).toThrow(
      /at least one value/u,
    );
    expect(() => select((row) => row.eq("a", Number.NaN))).toThrow(
      /not a SQL number/u,
    );
    expect(() => select((row) => row.eq("a", asValue({ x: 1 })))).toThrow(
      /object is not a SQL literal/u,
    );
    expect(() => select((row) => row.and())).toThrow(/at least one/u);
    expect(() =>
      select((row) => row.permitted("a", invoice.read, { scope: "Bad-Scope" })),
    ).toThrow(/snake_case/u);
    expect(() =>
      select((row) => row.permitted("a", invoice.read, { grant: 0 })),
    ).toThrow(/positive integer/u);
  });

  it("takes only conditions the builder made, never SQL text", () => {
    const untyped = rlsPolicies();
    // SAFETY: an untyped caller can hand over a string or a lookalike object.
    const fake = { sql: "true" } as never;
    expect(() =>
      untyped.policy("public.t", {
        name: "p",
        command: "select",
        using: () => fake,
      }),
    ).toThrow(/not SQL text/u);
    expect(() =>
      untyped.policy("public.t", {
        name: "p",
        command: "select",
        using: (row) => row.or(row.always(), fake),
      }),
    ).toThrow(/not SQL text/u);
  });

  it("requires the clauses each command reads, so no policy grants nothing", () => {
    const untyped = rlsPolicies();
    // SAFETY: each input is a shape the types refuse, as an untyped caller could pass it.
    const build = (input: unknown): unknown =>
      untyped.policy(
        "public.t",
        input as RlsPolicyInput<Record<string, unknown>>,
      );
    const yes = (row: { always: () => unknown }): unknown => row.always();
    expect(() =>
      build({ name: "p", command: "insert", using: yes, check: yes }),
    ).toThrow(/insert takes no using/u);
    expect(() => build({ name: "p", command: "insert" })).toThrow(
      /insert needs check/u,
    );
    expect(() =>
      build({ name: "p", command: "select", using: yes, check: yes }),
    ).toThrow(/select takes no check/u);
    expect(() => build({ name: "p", command: "delete" })).toThrow(
      /delete needs using/u,
    );
    expect(() => build({ name: "p", command: "update", using: yes })).toThrow(
      /update needs using and check/u,
    );
    expect(() => build({ name: "p", command: "all" })).toThrow(
      /all needs using/u,
    );
    expect(() => build({ name: "p", command: "merge", using: yes })).toThrow(
      /unknown command merge/u,
    );
  });

  it("refuses service_role, an empty role list, a long name and a table without a schema", () => {
    const untyped = rlsPolicies();
    const select = (input: {
      readonly name?: string;
      readonly to?: readonly string[];
      readonly table?: string;
    }): unknown =>
      // SAFETY: the test passes a table without a schema, as an untyped caller could.
      untyped.policy((input.table ?? "public.t") as "public.t", {
        name: input.name ?? "p",
        command: "select",
        ...(input.to === undefined ? {} : { to: input.to }),
        using: (row) => row.always(),
      });
    expect(() => select({ to: ["service_role"] })).toThrow(
      /bypasses row level security/u,
    );
    expect(() => select({ to: [] })).toThrow(/at least one role/u);
    expect(() => select({ name: "n".repeat(64) })).toThrow(/over 63 bytes/u);
    expect(select({ name: "n".repeat(63) })).toBeDefined();
    expect(() => select({ table: "invoices" })).toThrow(
      /must name its schema/u,
    );
  });

  it("joins policies into one script, with drop policy on request and no duplicate names", () => {
    const drop = rlsPolicies<Database>({ drop: true });
    const read = drop.policy("public.invoices", {
      name: "invoices_select",
      command: "select",
      as: "restrictive",
      to: ["anon", "authenticated"],
      using: (row) => row.isNull("deleted_at"),
    });
    expect(drop.sql([read])).toBe(
      [
        'drop policy if exists "invoices_select" on "public"."invoices";',
        'create policy "invoices_select" on "public"."invoices"',
        "  as restrictive",
        "  for select",
        "  to anon, authenticated",
        '  using ("deleted_at" is null);',
        "",
      ].join("\n"),
    );
    expect(() => drop.sql([read, read])).toThrow(
      /two policies are named 'invoices_select' on public.invoices/u,
    );
  });
});
