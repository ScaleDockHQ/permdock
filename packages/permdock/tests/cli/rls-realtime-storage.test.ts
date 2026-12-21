import { readFileSync } from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";

import {
  helperCallKeys,
  helperTablePolicies,
} from "../../src/cli/sql/helper-calls.ts";
import { supabaseRls } from "../../src/supabase/index.ts";
import { project, removeProjects } from "./doctor-kit.ts";
import { rlsGenerate } from "./rls-call.ts";

describe("rls realtime storage", () => {
  afterAll(removeProjects);

  const policyPath = path.join(
    import.meta.dirname,
    "../fixtures/named-scopes.ts",
  );

  const realtime = {
    topics: {
      "org:{organization}:assets": {
        read: { key: "asset.read" },
        write: { key: "asset.update" },
      },
    },
  };

  const storage = {
    buckets: {
      "asset-files": {
        scope: "organization",
        read: { key: "asset.read" },
        write: { key: "asset.update" },
        delete: { key: "asset.delete" },
      },
    },
  };

  async function generate(
    rls: Record<string, unknown>,
    dialect = "supabase",
  ): Promise<{ code: number; sql: string; output: string }> {
    const cwd = project({
      "permdock.config.ts": `export default ${JSON.stringify({
        permissions: policyPath,
        policy: policyPath,
        rls: {
          dialect,
          actions: { accept: "none", pay: "none", disable: "none" },
          ...rls,
        },
      })};\n`,
    });
    const result = await rlsGenerate(["--out", "rls.sql"], { cwd });
    let sql = "";
    try {
      sql = readFileSync(path.join(cwd, "rls.sql"), "utf8");
    } catch {
      sql = "";
    }
    return { code: result.code, sql, output: result.stdout + result.stderr };
  }

  const IDS = `= any(array(select x::text from "permdock".permitted_organization_ids_by_permission`;

  const storedRow = (
    resource: string,
    folder: number,
    idType: string,
    scopeType: string,
    scopeField: string,
  ): string => {
    const folderPath = `(case when length(name) - length(replace(name, '/', '')) >= ${String(folder)} then split_part(name, '/', ${String(folder)}) end)`;
    return `json_populate_record(null::"public"."${resource}", json_build_object('id', ${folderPath}::${idType}, '${scopeField}', ${folderPath}::${scopeType}))`;
  };

  describe("rls.realtime and rls.storage", () => {
    it("writes realtime.messages policies per topic pattern", async () => {
      const { code, sql } = await generate({ realtime });
      expect(code).toBe(0);
      expect(sql)
        .toContain(`create policy "permdock_realtime_org_organization_assets_select"
  on "realtime"."messages"
  as permissive
  for select
  to authenticated
  using (extension in ('broadcast', 'presence')
    and (select realtime.topic()) ~ '^org:[^:]+:assets$'
    and split_part((select realtime.topic()), ':', 2) ${IDS}('asset.read') x)));`);
      expect(sql).toContain(`for insert
  to authenticated
  with check (extension in ('broadcast', 'presence')`);
      expect(sql).toContain(`${IDS}('asset.update') x)));`);
      expect(sql).not.toContain("_persist_insert");
      expect(sql).not.toMatch(/alter table "realtime"|grant .* on "realtime"/u);
    });

    it("emits a distinct opt-in broadcast persistence policy when topic.persist is set", async () => {
      const { code, sql } = await generate({
        realtime: {
          topics: {
            "org:{organization}:assets": {
              read: { key: "asset.read" },
              persist: { key: "asset.update" },
            },
          },
        },
      });
      expect(code).toBe(0);
      expect(sql).toContain(
        `create policy "permdock_realtime_org_organization_assets_persist_insert"`,
      );
      expect(sql).toContain(`with check (extension = 'broadcast'`);
    });

    it("writes storage.objects policies per bucket, keyed by the scope folder", async () => {
      const { code, sql } = await generate({
        storage: {
          buckets: {
            "asset-files": { ...storage.buckets["asset-files"], folder: 2 },
          },
        },
      });
      expect(code).toBe(0);
      const id = `"permdock".can_asset(${storedRow("asset", 2, "uuid", "uuid", "organization_id")},`;
      expect(sql).toContain(`create policy "permdock_storage_asset_files_select"
  on "storage"."objects"
  as permissive
  for select
  to authenticated
  using (bucket_id = 'asset-files'
    and ${id} 'asset.read'::text));`);
      expect(sql).toMatch(
        /"permdock_storage_asset_files_insert"[\s\S]*?for insert\n {2}to authenticated\n {2}with check \(bucket_id/u,
      );
      expect(sql).toMatch(
        /"permdock_storage_asset_files_update"[\s\S]*?using \(bucket_id[\s\S]*?with check \(bucket_id/u,
      );
      expect(sql).toContain(`${id} 'asset.delete'::text));`);
      expect(sql).toContain(
        'create or replace function "permdock".can_asset(p_id uuid, p_permission text)',
      );
      expect(sql).not.toMatch(/alter table "storage"|grant .* on "storage"/u);
    });

    it("calls only the permission-key forms, so doctor PD037 never flags them", async () => {
      const { sql } = await generate({ realtime, storage });
      expect(await helperTablePolicies(sql)).toStrictEqual([]);
      expect(helperCallKeys(sql)).toStrictEqual(
        expect.arrayContaining(["asset.read", "asset.update"]),
      );
      expect(sql).toContain(
        `"permdock".can_asset(${storedRow("asset", 1, "uuid", "uuid", "organization_id")}, 'asset.delete'::text)`,
      );
    });

    it("checks a bucket through can_<resource>, row conditions included", async () => {
      const { code, sql, output } = await generate({
        storage: {
          buckets: {
            b: { scope: "organization", read: { key: "quote.read" } },
          },
        },
      });
      expect(code).toBe(0);
      expect(sql).toContain(
        `"permdock".can_quote(${storedRow("quote", 1, "uuid", "uuid", "organization_id")}, 'quote.read'::text)`,
      );
      expect(sql).not.toContain(
        "permitted_organization_ids_by_permission('quote.read')",
      );
      expect(output).not.toContain("whose grants carry row conditions");
    });

    it("lifts a plain folder check only for reads without another row guard", async () => {
      const files = {
        buckets: {
          files: {
            scope: "organization",
            read: { key: "asset.update" },
            write: { key: "asset.update" },
          },
        },
      };
      const row = storedRow("asset", 1, "uuid", "uuid", "organization_id");
      const actions = {
        accept: "none",
        pay: "none",
        disable: "none",
        update: "select",
      };
      const { sql } = await generate({ storage: files, actions });
      expect(sql).toContain(
        `(case when length(name) - length(replace(name, '/', '')) >= 1 then split_part(name, '/', 1) end)::uuid = any(array(select "permdock".permitted_organization_ids('asset.update')))`,
      );
      expect(sql).not.toContain(`(${row})."organization_id"`);
      expect(sql).toContain(
        `with check (bucket_id = 'files'\n    and "permdock".can_asset(${row}, 'asset.update'::text))`,
      );
      const guarded = await generate({
        storage: files,
        actions,
        tenantAuthentication: {
          table: "auth_settings",
          columns: { tenant: "org_id", aal: "aal" },
        },
      });
      expect(guarded.sql).toContain(
        `using (bucket_id = 'files'\n    and "permdock".can_asset(${row}, 'asset.update'::text))`,
      );
      const withCustomRoles = await generate({
        storage: files,
        actions,
        customRoles: { table: "custom_roles", roleKeys: "column" },
      });
      expect(withCustomRoles.sql).toContain(
        `(case when length(name) - length(replace(name, '/', '')) >= 1 then split_part(name, '/', 1) end)::uuid = any(array(select "permdock".permitted_organization_ids('asset.update')))`,
      );
      expect(withCustomRoles.sql).not.toContain(`(${row})."organization_id"`);
    });

    it("casts a text id and a text scope column when idTypes says so", async () => {
      const { code, sql } = await generate({
        idTypes: { "*": "text" },
        scopeTypes: { organization: "text" },
        storage,
      });
      expect(code).toBe(0);
      expect(sql).toContain(
        `"permdock".can_asset(${storedRow("asset", 1, "text", "text", "organization_id")}, 'asset.read'::text)`,
      );
      expect(sql).toContain(
        'create or replace function "permdock".can_asset(p_id text, p_permission text)',
      );
      expect(sql).toContain('where permdock_row."id" = p_id');
    });

    it("adds read-only actor policies on the write commands", async () => {
      const { code, sql } = await generate({
        readOnlyActors: true,
        realtime,
        storage,
      });
      expect(code).toBe(0);
      for (const name of [
        "realtime_messages_insert_read_only_actors",
        "storage_objects_insert_read_only_actors",
        "storage_objects_update_read_only_actors",
        "storage_objects_delete_read_only_actors",
      ]) {
        expect(sql).toContain(`create policy "${name}"`);
      }
      expect(sql).not.toContain("realtime_messages_select_read_only_actors");
    });

    it("puts the policies in the policies part with --split, and in the drizzle migration", async () => {
      const cwd = project({
        "permdock.config.ts": `export default ${JSON.stringify({
          permissions: policyPath,
          policy: policyPath,
          rls: { dialect: "supabase", storage },
        })};\n`,
      });
      const split = await rlsGenerate(
        [
          "--target",
          "sql",
          "--split",
          "helpers,policies",
          "--out",
          "rls.{part}.sql",
          "--schemas",
          "migrations",
        ],
        { cwd },
      );
      expect(split.code).toBe(0);
      const read = (name: string): string =>
        readFileSync(path.join(cwd, name), "utf8");
      expect(read("rls.policies.sql")).toContain(
        `create policy "permdock_storage_asset_files_select"`,
      );
      expect(read("rls.helpers.sql")).not.toContain("storage.objects");

      const drizzle = await rlsGenerate(
        ["--target", "drizzle", "--out", "rls.ts"],
        { cwd },
      );
      expect(drizzle.code).toBe(0);
      expect(read("rls.migration.sql")).toContain(
        `create policy "permdock_storage_asset_files_delete"`,
      );
      expect(read("rls.ts")).not.toContain("storage");
    });

    it("warns and writes none with --helpers-only", async () => {
      const { code, sql, output } = await generate({
        helpersOnly: true,
        realtime,
      });
      expect(code).toBe(0);
      expect(output).toContain("rls.realtime and rls.storage add policies");
      expect(sql).not.toContain("realtime.messages");
    });

    it.each([
      [
        "a dialect other than supabase",
        { realtime },
        "neon",
        "need --dialect supabase",
      ],
      [
        "a pattern without a scope segment",
        {
          realtime: {
            topics: {
              "org:chat": realtime.topics["org:{organization}:assets"],
            },
          },
        },
        "supabase",
        "exactly one '{<scope>}' segment",
      ],
      [
        "two scope segments",
        {
          realtime: {
            topics: {
              "{organization}:{customer}": { read: { key: "asset.read" } },
            },
          },
        },
        "supabase",
        "exactly one '{<scope>}' segment",
      ],
      [
        "an undeclared scope",
        {
          realtime: {
            topics: { "team:{team}": { read: { key: "asset.read" } } },
          },
        },
        "supabase",
        "names the scope 'team'",
      ],
      [
        "a missing read",
        { realtime: { topics: { "org:{organization}": {} } } },
        "supabase",
        ".read is required",
      ],
      [
        "an unknown permission",
        {
          storage: {
            buckets: {
              b: { scope: "organization", read: { key: "nope.read" } },
            },
          },
        },
        "supabase",
        "must be a permission reference",
      ],
      [
        "a bucket with no command",
        { storage: { buckets: { b: { scope: "organization" } } } },
        "supabase",
        "needs read, write or delete",
      ],
      [
        "a bad folder",
        {
          storage: {
            buckets: { b: { ...storage.buckets["asset-files"], folder: 0 } },
          },
        },
        "supabase",
        "folder must be a positive integer",
      ],
      [
        "two patterns with the same policy name",
        {
          realtime: {
            topics: {
              "a-b:{organization}": { read: { key: "asset.read" } },
              "a_b:{organization}": { read: { key: "asset.read" } },
            },
          },
        },
        "supabase",
        "both name the policy permdock_realtime_a_b_organization_select",
      ],
      [
        "a name over 63 bytes",
        {
          storage: {
            buckets: { ["b".repeat(50)]: storage.buckets["asset-files"] },
          },
        },
        "supabase",
        "longer than Postgres's 63 bytes",
      ],
    ])("refuses %s", async (_label, rls, dialect, message) => {
      const { code, output } = await generate(rls, dialect);
      expect(code).toBe(2);
      expect(output).toContain(message);
    });

    it("passes realtime and storage through supabaseRls", () => {
      expect(supabaseRls({ realtime, storage })).toMatchObject({
        dialect: "supabase",
        realtime,
        storage,
      });
      expect(supabaseRls()).not.toHaveProperty("realtime");
    });
  });
});
