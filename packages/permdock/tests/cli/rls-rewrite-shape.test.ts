import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";

import { indexLeads, policyRule } from "../../src/cli/doctor/policy-rules.ts";
import {
  rewriteShapeSql,
  runRewriteShape,
} from "../../src/cli/rls/rewrite-shape.ts";
import { nodeFiles } from "../../src/cli/shared/doctor-files.ts";

const TMP = path.join(import.meta.dirname, "../../tmp");
mkdirSync(TMP, { recursive: true });
const root = mkdtempSync(path.join(TMP, "rls-rewrite-shape-"));

const TABLE = `create table public.doc (id uuid primary key, org_id uuid not null, status text);
create index doc_org_id_idx on public.doc (org_id);
`;

async function rewrite(sql: string, indexes: string = TABLE) {
  return rewriteShapeSql("doc.sql", sql, "permdock", indexLeads([indexes]));
}

describe("rls migrate --rewrite-shape", () => {
  afterAll(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it("rewrites using and with check, and keeps extra conditions and comments", async () => {
    const sql = `-- a comment before
create policy doc_update on public.doc for update to authenticated
  using (
    org_id in ( -- the tenants the key reaches
      select permdock.permitted_organization_ids('doc.update')
    )
    and status = 'draft'
  )
  with check (org_id IN (select "permdock".permitted_organization_ids('doc.update')));`;
    const { rewrites, skipped, text } = await rewrite(sql);
    expect(skipped).toStrictEqual([]);
    expect(rewrites.map((item) => [item.line, item.column])).toStrictEqual([
      [4, "org_id"],
      [9, "org_id"],
    ]);
    expect(text).toBe(`-- a comment before
create policy doc_update on public.doc for update to authenticated
  using (
    org_id = any(array( -- the tenants the key reaches
      select permdock.permitted_organization_ids('doc.update')
    ))
    and status = 'draft'
  )
  with check (org_id = any(array(select "permdock".permitted_organization_ids('doc.update'))));`);
  });

  it("rewrites alter policy and every ids helper form", async () => {
    const sql = `alter policy doc_read on public.doc using (
  org_id in (select permdock.member_organization_ids())
  or org_id in (select permdock.permitted_organization_ids_by_permission('doc.read'))
);`;
    const { text } = await rewrite(sql);
    expect(text).toBe(`alter policy doc_read on public.doc using (
  org_id = any(array(select permdock.member_organization_ids()))
  or org_id = any(array(select permdock.permitted_organization_ids_by_permission('doc.read')))
);`);
  });

  it("skips a column no index leads with, a subquery that does more, and = any (select ...)", async () => {
    const sql = `create policy a on public.doc for select using (status in (select permdock.permitted_organization_ids('doc.read')));
create policy b on public.doc for select using (org_id in (select permdock.permitted_organization_ids('doc.read') union select permdock.permitted_organization_ids('doc.list')));
create policy c on public.doc for select using (org_id = any (select permdock.permitted_organization_ids('doc.read')));`;
    const { rewrites, skipped, text } = await rewrite(sql);
    expect(rewrites).toStrictEqual([]);
    expect(text).toBe(sql);
    expect(skipped.map((item) => [item.policy, item.reason])).toStrictEqual([
      ["a", "no-index"],
      ["b", "not-plain"],
      ["c", "not-in"],
    ]);
  });

  it("skips a column only a partial index leads with, and counts one partial on is not null", async () => {
    const sql = `create policy a on public.doc for select using (org_id in (select permdock.permitted_organization_ids('doc.read')));`;
    const table = `create table public.doc (id uuid primary key, org_id uuid, status text);\n`;
    const partial = await rewrite(
      sql,
      `${table}create index doc_org_live on public.doc (org_id) where status = 'live';`,
    );
    expect(partial.skipped.map((item) => item.reason)).toStrictEqual([
      "no-index",
    ]);
    expect(partial.text).toBe(sql);
    const notNull = await rewrite(
      sql,
      `${table}create index doc_org_set on public.doc (org_id) where org_id is not null;`,
    );
    expect(notNull.skipped).toStrictEqual([]);
    expect(notNull.rewrites).toHaveLength(1);
  });

  it("leaves function bodies, other schemas and other subqueries alone", async () => {
    const sql = `create function f() returns setof uuid language sql as $$ select id from public.doc where org_id in (select permdock.permitted_organization_ids('doc.read')) $$;
create policy a on public.doc for select using (org_id in (select app.permitted_organization_ids('doc.read')));
create policy b on public.doc for select using (org_id in (select o.id from public.orgs o));`;
    const { rewrites, skipped, text } = await rewrite(sql);
    expect(rewrites).toStrictEqual([]);
    expect(skipped).toStrictEqual([]);
    expect(text).toBe(sql);
  });

  it("prints a diff and the count on a dry run, and writes only without --dry-run", async () => {
    const cwd = path.join(root, "project");
    mkdirSync(path.join(cwd, "supabase/schemas"), { recursive: true });
    mkdirSync(path.join(cwd, "supabase/migrations"), { recursive: true });
    const policies = `create policy doc_read on public.doc for select to authenticated
  using (org_id in (select permdock.permitted_organization_ids('doc.read')));`;
    writeFileSync(path.join(cwd, "supabase/schemas/doc.sql"), policies);
    writeFileSync(
      path.join(cwd, "supabase/migrations/20260101000000_doc.sql"),
      TABLE,
    );
    const input = {
      cwd,
      sql: "supabase/schemas",
      schema: "permdock",
      force: true,
      json: false,
    };
    const dry = await runRewriteShape({ ...input, write: false });
    expect(dry.code).toBe(0);
    expect(dry.output)
      .toBe(`--- supabase/schemas/doc.sql:2 policy doc_read on public.doc
- org_id in (select permdock.permitted_organization_ids('doc.read'))
+ org_id = any(array(select permdock.permitted_organization_ids('doc.read')))
rls migrate --rewrite-shape: would rewrite 1 predicate(s) in 1 policies in 1 file(s), skipped 0; drop --dry-run to apply them`);
    expect(
      readFileSync(path.join(cwd, "supabase/schemas/doc.sql"), "utf8"),
    ).toBe(policies);
    const wrote = await runRewriteShape({ ...input, write: true });
    expect(wrote.code).toBe(0);
    expect(
      readFileSync(path.join(cwd, "supabase/schemas/doc.sql"), "utf8"),
    ).toContain(
      "using (org_id = any(array(select permdock.permitted_organization_ids('doc.read'))));",
    );
  });

  describe("on applied migrations", () => {
    const SLOW = `create policy doc_read on public.doc for select to authenticated
  using (org_id in (select permdock.member_organization_ids()));
create policy doc_write on public.doc for update to authenticated
  using (org_id in (select permdock.permitted_organization_ids('doc.update')))
  with check (status <> 'locked');
create policy doc_gone on public.doc for delete to authenticated
  using (org_id in (select permdock.member_organization_ids()));
`;
    const FIRST = "supabase/migrations/20260101000000_doc.sql";
    const LATER = "supabase/migrations/20260102000000_more.sql";

    function project(): string {
      const cwd = mkdtempSync(path.join(root, "history-"));
      mkdirSync(path.join(cwd, "supabase/migrations"), { recursive: true });
      writeFileSync(path.join(cwd, FIRST), `${TABLE}${SLOW}`);
      writeFileSync(
        path.join(cwd, LATER),
        `drop policy doc_gone on public.doc;
alter policy doc_write on public.doc with check (status <> 'archived');
`,
      );
      return cwd;
    }

    const input = (cwd: string) => ({
      cwd,
      sql: "supabase/migrations",
      schema: "permdock",
      json: false,
      now: new Date(Date.UTC(2026, 0, 1)),
    });

    it("refuses to edit applied history and names the migration to write", async () => {
      const cwd = project();
      const result = await runRewriteShape({ ...input(cwd), write: true });
      expect(result).toStrictEqual({
        code: 2,
        output: `rls migrate --rewrite-shape: ${FIRST} is applied migration history, and a database that already ran it never runs an edit of it. Write a new migration that alters each policy instead: permdock rls migrate --rewrite-shape --sql supabase/migrations --out supabase/migrations/20260102000001_permdock_policy_shape.sql`,
      });
      expect(readFileSync(path.join(cwd, FIRST), "utf8")).toBe(
        `${TABLE}${SLOW}`,
      );
    });

    it("writes one alter policy per policy the migrations leave, and PD146 stops once it exists", async () => {
      const cwd = project();
      const out = "supabase/migrations/20260103000000_policy_shape.sql";
      const config = { doctor: { migrations: ["supabase/migrations"] } };
      expect(
        (await policyRule("PD146", cwd, config)).map((item) => item.target),
      ).toStrictEqual([
        `${FIRST}:public.doc:doc_read:org_id`,
        `${FIRST}:public.doc:doc_write:org_id`,
      ]);
      const dry = await runRewriteShape({ ...input(cwd), write: false, out });
      expect(dry.output).toContain(
        `would write 2 alter policy statement(s) for 2 predicate(s) to ${out}`,
      );
      expect(await policyRule("PD146", cwd, config)).toHaveLength(2);
      const wrote = await runRewriteShape({ ...input(cwd), write: true, out });
      expect(wrote.code).toBe(0);
      const sql = readFileSync(path.join(cwd, out), "utf8");
      expect(sql).toContain(`-- ${FIRST}:3
alter policy "doc_read" on "public"."doc"
  using (org_id = any(array(select permdock.member_organization_ids())));`);
      expect(sql).toContain(`-- ${LATER}:2
alter policy "doc_write" on "public"."doc"
  using (org_id = any(array(select permdock.permitted_organization_ids('doc.update'))))
  with check (status <> 'archived');`);
      expect(sql).not.toContain("doc_gone");
      expect(readFileSync(path.join(cwd, FIRST), "utf8")).toBe(
        `${TABLE}${SLOW}`,
      );
      // A doctor run caches what it read per files object; this is a new run.
      expect(
        await policyRule("PD146", cwd, config, { ...nodeFiles }),
      ).toStrictEqual([]);
      const same = await runRewriteShape({ ...input(cwd), write: true, out });
      expect(same.code).toBe(2);
      const again = await runRewriteShape({
        ...input(cwd),
        write: true,
        out: "supabase/migrations/20260104000000_policy_shape.sql",
      });
      expect(again.output).toContain("no policy to rewrite");
    });
  });
});
