import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

import { policyRuleFindings } from "../../src/cli/doctor/policy-rules.ts";
import { rlsGenerate } from "./rls-call.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURES = join(HERE, "../../../../tests/integration/fixtures");
const TMP = join(HERE, "../../tmp");
const out = mkdtempSync(join(TMP, "rls-generated-policy-rules-"));

/** Fixtures with denies, read-only actors and realtime or storage policies. */
const FIXTURES_WITH_DENIES = [
  "abac",
  "deny-update-pair",
  "permission-denies",
  "read-only-actors",
  "break-glass",
  "permitted-users",
  "realtime-storage",
];

describe("generated policies against the policy rules", () => {
  afterAll(() => {
    rmSync(out, { recursive: true, force: true });
  });

  it.each(FIXTURES_WITH_DENIES)(
    "writes policies the policy rules accept (%s)",
    async (fixture) => {
      const file = join(out, `${fixture}.sql`);
      const result = await rlsGenerate(["--target", "sql", "--out", file], {
        cwd: join(FIXTURES, fixture),
      });
      expect([result.code, result.stderr]).toStrictEqual([0, ""]);
      const sql = readFileSync(file, "utf8");
      const tables = [
        ...new Set(
          [...sql.matchAll(/^\s+on ("?[\w.]+"?(?:\."?\w+"?)?)$/gmu)].map(
            (match) => match[1] ?? "",
          ),
        ),
      ];
      // Supabase's default privileges grant every command on a new table, so
      // the generated revoke and grants alone decide who may run what.
      const created = tables
        .map((table) => `create table ${table} (id uuid primary key);`)
        .join("\n");
      const findings = await policyRuleFindings(
        [
          { file: "tables.sql", text: created, generated: false },
          { file: `${fixture}.sql`, text: sql, generated: true },
        ],
        "permdock",
        { supabaseDefaults: true },
      );
      expect(
        findings
          .filter((item) =>
            [
              "PD148",
              "PD149",
              "PD150",
              "PD151",
              "PD152",
              "PD153",
              "PD154",
            ].includes(item.code),
          )
          .map((item) => item.message),
      ).toStrictEqual([]);
    },
  );
});
