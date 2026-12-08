import { afterAll, describe, expect, it } from "vitest";

import type { DoctorFinding } from "../../src/cli/shared/doctor-types.ts";
import type { PermDockConfig } from "../../src/cli/types.ts";

import { policyRule } from "../../src/cli/doctor/policy-rules.ts";
import { project, removeProjects } from "./doctor-kit.ts";

describe("doctor policy rules", () => {
  afterAll(removeProjects);

  const config: PermDockConfig = {};
  const MIGRATION = "supabase/migrations/20260101000000_app.sql";
  const TABLE = `create table public.doc (id uuid primary key, org_id uuid not null, owner_id uuid);\n`;
  const INDEX = `create index doc_org_id_idx on public.doc (org_id);\n`;

  const migration = (sql: string): string => project({ [MIGRATION]: sql });
  const messages = (findings: readonly DoctorFinding[]): readonly string[] =>
    findings.map((item) => item.message);

  describe("PD146 tenant predicate as a subquery", () => {
    it("reports in (select permitted_*_ids()) and fixes it with the array form", async () => {
      const cwd = migration(
        `${TABLE}${INDEX}create policy doc_read on public.doc for select to authenticated\n  using (org_id in (select permdock.permitted_organization_ids('doc.read')));`,
      );
      const findings = await policyRule("PD146", cwd, config);
      expect(messages(findings)).toStrictEqual([
        `${MIGRATION}:4 policy doc_read on public.doc tests org_id in (select permitted_organization_ids(...)), which Postgres plans as a hashed SubPlan filter, so a read without its own org_id filter scans the table`,
      ]);
      expect(findings[0]?.fix).toContain(
        "org_id = any(array(select permitted_organization_ids(...)))",
      );
    });

    it("accepts the array forms, member and by-permission helpers included", async () => {
      const cwd = migration(
        `${TABLE}${INDEX}create policy doc_read on public.doc for select to authenticated
  using (org_id = any(array(select permdock.permitted_organization_ids('doc.read')))
    or org_id = any((select permdock.permitted_organization_id_array('doc.list'))::uuid[])
    or org_id = any(array(select permdock.member_organization_ids()))
    or org_id = any(array(select permdock.permitted_organization_ids_by_permission('doc.read'))));`,
      );
      expect(await policyRule("PD146", cwd, config)).toStrictEqual([]);
    });

    it("leaves helpers of another schema and generated output alone", async () => {
      const cwd = project({
        [MIGRATION]: `${TABLE}${INDEX}create policy doc_read on public.doc for select to authenticated using (org_id in (select app.permitted_organization_ids('doc.read')));`,
        "supabase/schemas/permdock/policies.sql": `create policy gen on public.doc for select to authenticated using (org_id in (select permdock.member_organization_ids()));`,
      });
      expect(await policyRule("PD146", cwd, config)).toStrictEqual([]);
    });

    it("names = any (select ...) as written", async () => {
      const cwd = migration(
        `${TABLE}${INDEX}create policy doc_read on public.doc for select to authenticated using (org_id = any (select permdock.member_organization_ids()));`,
      );
      expect(messages(await policyRule("PD146", cwd, config))).toStrictEqual([
        `${MIGRATION}:3 policy doc_read on public.doc tests org_id = any (select member_organization_ids(...)), which Postgres plans as a hashed SubPlan filter, so a read without its own org_id filter scans the table`,
      ]);
    });

    it("judges the policy a later migration altered or dropped", async () => {
      const slow = `create policy doc_read on public.doc for select to authenticated using (org_id in (select permdock.member_organization_ids()));\n`;
      const later = "supabase/migrations/20260102000000_shape.sql";
      const altered = project({
        [MIGRATION]: `${TABLE}${INDEX}${slow}`,
        [later]: `alter policy doc_read on public.doc using (org_id = any(array(select permdock.member_organization_ids())));`,
      });
      expect(await policyRule("PD146", altered, config)).toStrictEqual([]);
      const dropped = project({
        [MIGRATION]: `${TABLE}${INDEX}${slow}`,
        [later]: "drop policy doc_read on public.doc;",
      });
      expect(await policyRule("PD146", dropped, config)).toStrictEqual([]);
      const renamedOnly = project({
        [MIGRATION]: `${TABLE}${INDEX}${slow}`,
        [later]: "alter policy doc_read on public.doc rename to doc_select;",
      });
      expect(await policyRule("PD146", renamedOnly, config)).toHaveLength(1);
    });

    it("tells to create the index first when none leads with the column", async () => {
      const cwd = migration(
        `${TABLE}create policy doc_read on public.doc for select to authenticated using (org_id in (select permdock.member_organization_ids()));`,
      );
      const [finding] = await policyRule("PD146", cwd, config);
      expect(finding?.fix).toMatch(
        /^create index on public\.doc \(org_id\), then/u,
      );
    });
  });

  describe("PD147 tenant predicate without an index", () => {
    const policy = `create policy doc_read on public.doc for select to authenticated using (org_id = any(array(select permdock.permitted_organization_ids('doc.read'))));`;

    it("tells how to build the index without blocking writes on Supabase", async () => {
      const [finding] = await policyRule(
        "PD147",
        migration(`${TABLE}${policy}`),
        config,
      );
      expect(finding?.fix).toContain(
        "build it first with create index concurrently if not exists doc_org_id_idx on public.doc (org_id) against the database, then commit create index if not exists doc_org_id_idx on public.doc (org_id) in a migration",
      );
    });

    it("reports a tested column no index leads with", async () => {
      expect(
        messages(
          await policyRule("PD147", migration(`${TABLE}${policy}`), config),
        ),
      ).toStrictEqual([
        `${MIGRATION}:2 policy doc_read on public.doc tests org_id against a PermDock helper, and no index leads with org_id, so Postgres filters every row`,
      ]);
    });

    it("counts an index, a unique key or a primary key that leads with the column", async () => {
      for (const keyed of [
        `${TABLE}${INDEX}`,
        `create table public.doc (id uuid primary key, org_id uuid not null, unique (org_id, id));\n`,
        `create table public.doc (org_id uuid primary key);\n`,
        `${TABLE}alter table public.doc add constraint doc_org unique (org_id, owner_id);\n`,
        `${TABLE}create index doc_org_live on public.doc (org_id) where org_id is not null;\n`,
        `${TABLE}create index doc_org_live on public.doc using btree ("org_id") where ("org_id" IS NOT NULL);\n`,
      ]) {
        expect(
          await policyRule("PD147", migration(`${keyed}${policy}`), config),
        ).toStrictEqual([]);
      }
    });

    it("does not count a partial index or one another access method builds", async () => {
      for (const partial of [
        `${TABLE}create index doc_org_active on public.doc (org_id) where owner_id is not null;\n`,
        `${TABLE}create index doc_org_active on public.doc (org_id) where active;\n`,
        `${TABLE}create index doc_org_hash on public.doc using hash (org_id);\n`,
      ]) {
        expect(
          (
            await policyRule("PD147", migration(`${partial}${policy}`), config)
          ).map((item) => item.target),
        ).toStrictEqual(["public.doc.org_id"]);
      }
    });
  });

  describe("PD148 clauses Postgres rejects", () => {
    it("reports using on insert and with check on select or delete", async () => {
      const cwd =
        migration(`create policy a on public.doc for insert to authenticated using (true);
create policy b on public.doc for select to authenticated using (true) with check (true);
create policy c on public.doc for delete to authenticated using (true) with check (true);`);
      expect(messages(await policyRule("PD148", cwd, config))).toStrictEqual([
        `${MIGRATION}:1 insert policy a on public.doc has using, which Postgres rejects: only with check applies to insert`,
        `${MIGRATION}:2 select policy b on public.doc has with check, which Postgres rejects for select`,
        `${MIGRATION}:3 delete policy c on public.doc has with check, which Postgres rejects for delete`,
      ]);
    });

    it("accepts the clauses each command takes", async () => {
      const cwd =
        migration(`create policy a on public.doc for insert to authenticated with check (true);
create policy b on public.doc for select to authenticated using (true);
create policy c on public.doc for update to authenticated using (true) with check (true);
create policy d on public.doc to authenticated using (true) with check (true);`);
      expect(await policyRule("PD148", cwd, config)).toStrictEqual([]);
    });
  });

  describe("PD149 a policy without a condition", () => {
    it("reports a permissive policy that grants nothing and a restrictive one that restricts nothing", async () => {
      const cwd =
        migration(`create policy a on public.doc for select to authenticated;
create policy b on public.doc for update to authenticated with check (true);
create policy c on public.doc for insert to authenticated;
create policy d on public.doc as restrictive for all to authenticated;`);
      expect(messages(await policyRule("PD149", cwd, config))).toStrictEqual([
        `${MIGRATION}:1 permissive select policy a on public.doc has no using, so it grants nothing`,
        `${MIGRATION}:2 permissive update policy b on public.doc has no using, so it grants nothing`,
        `${MIGRATION}:3 permissive insert policy c on public.doc has no with check, so it grants nothing`,
        `${MIGRATION}:4 restrictive all policy d on public.doc has no using, so it restricts nothing`,
      ]);
    });

    it("accepts a restrictive update with only with check and a for all with only using", async () => {
      const cwd =
        migration(`create policy a on public.doc as restrictive for update to authenticated with check (owner_id is not null);
create policy b on public.doc for all to authenticated using (true);`);
      expect(await policyRule("PD149", cwd, config)).toStrictEqual([]);
    });
  });

  describe("PD150 duplicate policy names", () => {
    it("reports a second create policy of one name on one table", async () => {
      const cwd =
        migration(`create policy doc_read on public.doc for select to authenticated using (true);
create policy doc_read on doc for select to authenticated using (false);`);
      expect(messages(await policyRule("PD150", cwd, config))).toStrictEqual([
        `${MIGRATION}:2 creates policy doc_read on public.doc, which ${MIGRATION}:1 already created, so the migration fails with policy already exists`,
      ]);
    });

    it("accepts a drop, a rename, another table and the schema files beside the migrations", async () => {
      const cwd = project({
        [MIGRATION]: `create policy doc_read on public.doc for select to authenticated using (true);
drop policy if exists doc_read on public.doc;
create policy doc_read on public.doc for select to authenticated using (true);
alter policy doc_read on public.doc rename to doc_read_old;
create policy doc_read on public.doc for select to authenticated using (true);
create policy doc_read on public.note for select to authenticated using (true);`,
        "supabase/schemas/doc.sql": `create policy doc_read on public.doc for select to authenticated using (true);`,
      });
      expect(await policyRule("PD150", cwd, config)).toStrictEqual([]);
    });
  });

  describe("PD151 a policy that reads its own table", () => {
    it("reports a read of the policy's table in a subquery", async () => {
      const cwd =
        migration(`create policy members_read on public.organization_members for select to authenticated
  using (organization_id in (select m.organization_id from organization_members m where m.user_id = (select auth.uid())));`);
      expect(messages(await policyRule("PD151", cwd, config))).toStrictEqual([
        `${MIGRATION}:1 policy members_read on public.organization_members reads public.organization_members itself, so every query on it fails with 42P17 infinite recursion detected in policy`,
      ]);
    });

    it("accepts a read through a security definer helper and a read of another table", async () => {
      const cwd =
        migration(`create policy members_read on public.organization_members for select to authenticated
  using (organization_id = any(array(select permdock.member_organization_ids())));
create policy doc_read on public.doc for select to authenticated
  using (exists (select 1 from public.organization_members m where m.organization_id = doc.org_id));`);
      expect(await policyRule("PD151", cwd, config)).toStrictEqual([]);
    });
  });

  describe("PD152 a policy for a role without the table privilege", () => {
    const POLICIES = `create policy doc_read on public.doc for select to authenticated using (true);
create policy doc_write on public.doc for insert to authenticated with check (true);
create policy doc_any on public.doc for all to anon using (true);
`;

    it("reports a role whose privileges a revoke took away", async () => {
      const cwd = migration(
        `${TABLE}revoke all on table public.doc from anon, authenticated;
grant select on table public.doc to authenticated;
${POLICIES}`,
      );
      expect(messages(await policyRule("PD152", cwd, config))).toStrictEqual([
        `${MIGRATION}:5 permissive insert policy doc_write on public.doc is for authenticated, which holds no insert privilege on public.doc, so Postgres refuses the command before the policy applies`,
        `${MIGRATION}:6 permissive all policy doc_any on public.doc is for anon, which holds no select, insert, update or delete privilege on public.doc, so Postgres refuses the command before the policy applies`,
      ]);
    });

    it("reports a table outside Supabase's defaults and one whose default privileges were revoked", async () => {
      const cwd = migration(
        `alter default privileges in schema public revoke all on tables from anon, authenticated;
${TABLE}create policy doc_read on public.doc for select to authenticated using (true);
create table app.note (id uuid primary key);
grant select on app.note to anon;
create policy note_read on app.note for select to authenticated using (true);`,
      );
      expect(
        (await policyRule("PD152", cwd, config)).map((item) => item.target),
      ).toStrictEqual([
        `${MIGRATION}:public.doc:doc_read:authenticated`,
        `${MIGRATION}:app.note:note_read:authenticated`,
      ]);
    });

    it("accepts Supabase's defaults, grants, a grant to public or on all tables, and role members", async () => {
      const cwd = migration(
        `${TABLE}${POLICIES}create table app.a (id uuid primary key);
create table app.b (id uuid primary key);
create table app.c (id uuid primary key);
revoke all on app.a, app.b, app.c from anon;
grant select (id) on table app.a to anon;
grant select on all tables in schema app to authenticated;
grant insert on app.b to public;
grant authenticated to app_user;
create policy a_read on app.a for select to anon, authenticated using (true);
create policy b_write on app.b for insert to anon with check (true);
create policy c_read on app.c for select to app_user, service_role using (true);
create table app.d (id uuid primary key);
create policy d_read on app.d for select to authenticated using (true);`,
      );
      expect(await policyRule("PD152", cwd, config)).toStrictEqual([]);
    });
  });

  describe("PD153 a Realtime policy on payload or event", () => {
    it("reports a condition on payload or event", async () => {
      const cwd =
        migration(`create policy rt_read on realtime.messages for select to authenticated
  using ((select realtime.topic()) = 'room' and realtime.messages.payload ->> 'kind' = 'chat');
create policy rt_send on realtime.messages for insert to authenticated
  with check (event = 'typing');`);
      expect(messages(await policyRule("PD153", cwd, config))).toStrictEqual([
        `${MIGRATION}:1 policy rt_read on realtime.messages tests payload, which Realtime never fills: it authorizes a channel with a probe row that holds only topic and extension, so the condition never sees a message`,
        `${MIGRATION}:3 policy rt_send on realtime.messages tests event, which Realtime never fills: it authorizes a channel with a probe row that holds only topic and extension, so the condition never sees a message`,
      ]);
    });

    it("accepts the topic and extension, and payload on another table", async () => {
      const cwd =
        migration(`create policy rt_read on realtime.messages for select to authenticated
  using (extension in ('broadcast', 'presence') and split_part((select realtime.topic()), ':', 2) = any(array(select permdock.member_organization_ids()::text)));
create policy log_read on public.log for select to authenticated using (payload ->> 'kind' = 'chat');`);
      expect(await policyRule("PD153", cwd, config)).toStrictEqual([]);
    });
  });

  describe("PD154 storage.foldername in a Storage policy", () => {
    it("reports storage.foldername with a fix per origin", async () => {
      const cwd = project({
        [MIGRATION]: `create policy files_read on storage.objects for select to authenticated
  using (bucket_id = 'files' and (storage.foldername(name))[1] = any(array(select permdock.member_organization_ids()::text)));`,
        "supabase/schemas/permdock/policies.sql": `create policy gen on storage.objects for insert to authenticated with check ((storage.foldername(name))[2] = 'x');`,
      });
      const findings = await policyRule("PD154", cwd, config);
      expect(findings.map((item) => item.target)).toStrictEqual([
        `${MIGRATION}:storage.objects:files_read`,
        "supabase/schemas/permdock/policies.sql:storage.objects:gen",
      ]);
      expect(findings[0]?.fix).toMatch(/^write split_part\(name, '\/', n\)/u);
      expect(findings[1]?.fix).toMatch(
        /^regenerate with permdock generate --only rls/u,
      );
    });

    it("accepts split_part and path_tokens", async () => {
      const cwd =
        migration(`create policy files_read on storage.objects for select to authenticated
  using (bucket_id = 'files' and (split_part(name, '/', 1) = 'a' or path_tokens[2] = 'b'));`);
      expect(await policyRule("PD154", cwd, config)).toStrictEqual([]);
    });
  });
});
