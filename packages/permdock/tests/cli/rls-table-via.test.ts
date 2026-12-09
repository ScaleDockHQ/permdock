import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

import { run } from "../../src/cli/core/run.ts";
import { rlsGenerate } from "./rls-call.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../../../../tests/integration/fixtures/table-via");
const TMP = join(HERE, "../../tmp");

const temps: string[] = [];

describe("rls table via", () => {
  afterEach(() => {
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  function project(tables: string): string {
    mkdirSync(TMP, { recursive: true });
    const cwd = mkdtempSync(join(TMP, "table-via-"));
    temps.push(cwd);
    writeFileSync(
      join(cwd, "permdock.config.ts"),
      `export default {
  permissions: ${JSON.stringify(join(FIXTURE, "policy.ts"))},
  policy: ${JSON.stringify(join(FIXTURE, "policy.ts"))},
  rls: {
    dialect: 'guc',
    scopeTypes: { tenant: 'text' },
    authorize: 'database',
    tables: ${tables},
    memberships: { scopes: { org: { table: 'members', user: 'user_id', role: 'role', columns: { org: 'org_id' } } } },
  },
};
`,
    );
    return cwd;
  }

  const VIA = "{ table: 'cloud.environments', column: 'org_id', type: 'text' }";

  describe("rls.tables via", () => {
    it("names the helper after the parent table, singular, and keys on <parent>_id", async () => {
      const cwd = project(`{ deploy: { table: 'deployments', via: ${VIA} } }`);
      const generated = await rlsGenerate(["--target", "sql"], { cwd });
      expect(generated.code).toBe(0);
      const sql = readFileSync(join(cwd, "rls.sql"), "utf8");
      expect(sql).toContain("permitted_environment_ids");
      expect(sql).toContain('"environment_id" = any(array(select');
      const explained = await run(["rls", "explain"], { cwd });
      expect(explained.stdout).toContain(
        "deploy -> public.deployments via permitted_environment_ids over cloud.environments.org_id (public.deployments.environment_id)",
      );
    });

    it("takes key, id and scope from the entry", async () => {
      const cwd = project(
        `{ deploy: { via: { table: 'cloud.stages', column: 'org_id', key: 'stage', id: 'uid', type: 'text', scope: 'org' } } }`,
      );
      const generated = await rlsGenerate(["--target", "sql"], { cwd });
      expect(generated.code).toBe(0);
      const sql = readFileSync(join(cwd, "rls.sql"), "utf8");
      expect(sql).toContain("permitted_stage_ids");
      expect(sql).toContain('"stage" = any(array(select');
      expect(sql).toContain('select p."uid"');
    });

    it("refuses a scope the policy does not declare", async () => {
      const cwd = project(
        `{ deploy: { via: { table: 'cloud.environments', column: 'org_id', scope: 'team' } } }`,
      );
      const generated = await rlsGenerate(["--target", "sql"], { cwd });
      expect(generated.code).toBe(2);
      expect(generated.stdout + generated.stderr).toContain(
        "rls.tables.deploy.via.scope 'team' is not a scope of the policy",
      );
    });
  });

  describe("rls.tables via, several hops", () => {
    const HOPS = `[
      { table: 'cloud.environments', column: 'stage_id', type: 'text' },
      { table: 'cloud.stages', column: 'org_id', type: 'text' },
    ]`;

    it("chains the helpers, the last hop first, each over the next", async () => {
      const cwd = project(`{ deploy: { table: 'deployments', via: ${HOPS} } }`);
      const generated = await rlsGenerate(["--target", "sql"], { cwd });
      expect(generated.code).toBe(0);
      const sql = readFileSync(join(cwd, "rls.sql"), "utf8");
      const stage = sql.indexOf('function "permdock".permitted_stage_ids');
      const environment = sql.indexOf(
        'function "permdock".permitted_environment_ids',
      );
      expect(stage).toBeGreaterThan(-1);
      expect(environment).toBeGreaterThan(stage);
      expect(sql).toContain('p."org_id" = any(array(select');
      expect(sql).toContain("permitted_org_ids");
      expect(sql).toContain('p."stage_id" = any(array(select');
      expect(sql).toContain("permitted_stage_ids(p_grant)");
      // The policy filters on the first parent, uncorrelated.
      expect(sql).toContain('"environment_id" = any(array(select');
      const explained = await run(["rls", "explain"], { cwd });
      expect(explained.stdout).toContain(
        "cloud.environments.stage_id -> cloud.stages.org_id",
      );
    });

    it("refuses more than four hops, an empty list and a repeated table", async () => {
      const hop = (table: string): string =>
        `{ table: '${table}', column: 'x', type: 'text' }`;
      const five = ["a", "b", "c", "d", "e"].map((name) => hop(`s.${name}`));
      for (const [via, message] of [
        [`[${five.join(",")}]`, "lists 5 hops; give one to 4"],
        ["[]", "lists 0 hops"],
        [`[${hop("s.a")}, ${hop("s.b")}, ${hop("s.a")}]`, "same table twice"],
      ] as const) {
        const cwd = project(`{ deploy: { via: ${via} } }`);
        const generated = await rlsGenerate(["--target", "sql"], { cwd });
        expect(generated.code).toBe(2);
        expect(generated.stdout + generated.stderr).toContain(message);
      }
    });

    it("keeps key on the first hop and scope on the last", async () => {
      const keyed = project(
        `{ deploy: { via: [{ table: 'a.p', column: 'q' }, { table: 'a.q', column: 'org_id', key: 'k' }] } }`,
      );
      const first = await rlsGenerate(["--target", "sql"], { cwd: keyed });
      expect(first.code).toBe(2);
      expect(first.stdout + first.stderr).toContain(
        "only the first hop has a key",
      );
      const scoped = project(
        `{ deploy: { via: [{ table: 'a.p', column: 'q', scope: 'org' }, { table: 'a.q', column: 'org_id' }] } }`,
      );
      const second = await rlsGenerate(["--target", "sql"], { cwd: scoped });
      expect(second.code).toBe(2);
      expect(second.stdout + second.stderr).toContain(
        "only the last hop names the scope",
      );
    });

    it("refuses two resources that share a parent but reach different next hops", async () => {
      const cwd = project(`{
        deploy: { via: [{ table: 'a.env', column: 'stage_id' }, { table: 'a.stage', column: 'org_id' }] },
        release: { via: [{ table: 'a.env', column: 'region_id' }, { table: 'a.region', column: 'org_id' }] },
      }`);
      const generated = await rlsGenerate(["--target", "sql"], { cwd });
      expect(generated.code).toBe(2);
      expect(generated.stdout + generated.stderr).toContain(
        "permitted_env_ids",
      );
    });

    it("lists an index target for each hop's column", async () => {
      const cwd = project(`{ deploy: { table: 'deployments', via: ${HOPS} } }`);
      const generated = await rlsGenerate(["--target", "sql"], { cwd });
      expect(generated.code).toBe(0);
      const said = generated.stdout + generated.stderr;
      expect(said).toContain("create index on cloud.environments (stage_id)");
      expect(said).toContain("create index on cloud.stages (org_id)");
    });
  });
});
