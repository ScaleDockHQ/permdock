import { describe, expect, it } from "vitest";

import { declarativeSql } from "../../src/cli/sql/declarative.ts";

describe(declarativeSql, () => {
  it("drops the drop statements and replaces a trigger", () => {
    const out = declarativeSql(
      'drop trigger if exists "t" on "public"."a";\ncreate trigger "t"\n  after insert on "public"."a";\ndrop policy if exists "p" on "public"."a";\ncreate policy "p" on "public"."a";\n',
    );
    expect(out).not.toMatch(/drop /u);
    expect(out).toContain('create or replace trigger "t"');
    expect(out).toContain('create policy "p"');
  });

  it("writes plain create table and create unique index", () => {
    const out = declarativeSql(
      "create table if not exists app.docs (id uuid);\ncreate unique index if not exists docs_id on app.docs (id);\n",
    );
    expect(out).toBe(
      "create table app.docs (id uuid);\n\ncreate unique index docs_id on app.docs (id);\n",
    );
  });

  it("keeps if not exists on a schema two files share", () => {
    const out = declarativeSql(
      'create schema if not exists "permdock";\ncreate table if not exists "permdock".docs (id uuid);\n',
    );
    expect(out).toContain('create schema if not exists "permdock";');
    expect(out).toContain('create table "permdock".docs (id uuid);');
  });

  it("keeps a constraint trigger plain, which pg-delta cannot replace", () => {
    const out = declarativeSql(
      'drop trigger if exists "h" on "public"."a";\ncreate constraint trigger "h"\n  after delete on "public"."a" deferrable;\n',
    );
    expect(out).toContain('create constraint trigger "h"');
    expect(out).not.toContain("or replace constraint");
    expect(out).not.toContain("drop trigger");
  });

  it("keeps the pg-topo annotation above the statement it orders", () => {
    const sql =
      "-- pg-topo:requires table:public.jobs\ncreate function app.f() returns int language sql as $$ select 1 $$;\n";
    expect(
      declarativeSql(
        `drop function if exists app.f();\n-- pg-topo:requires table:public.jobs\ncreate trigger "t" after insert on public.jobs;\n${sql}`,
      ),
    ).toBe(
      `-- pg-topo:requires table:public.jobs\ncreate or replace trigger "t" after insert on public.jobs;\n\n${sql}`,
    );
  });
});
