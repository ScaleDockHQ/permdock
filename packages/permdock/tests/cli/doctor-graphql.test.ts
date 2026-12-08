import { afterAll, describe, expect, it } from "vitest";

import { pd158 } from "../../src/cli/doctor/graphql.ts";
import { project, removeProjects } from "./doctor-kit.ts";

describe("PD158 graphql_public exposed", () => {
  afterAll(removeProjects);

  const rls = { rls: {} };

  it.each([
    ["supabase/config.toml", '[api]\nschemas = ["public", "graphql_public"]\n'],
    [
      "supabase/config.jsonc",
      '{\n  // Data API\n  "api": { "schemas": ["public", "graphql_public"] }\n}\n',
    ],
  ])("reports graphql_public named in %s", (file, text) => {
    const findings = pd158(project({ [file]: text }), rls);
    expect(findings.map((item) => item.message)).toStrictEqual([
      `${file} exposes graphql_public through the Data API, so pg_graphql serves the tables PermDock's policies guard, and every GraphQL collection read counts every row the policy admits`,
    ]);
  });

  it("reports the default when api.schemas is unset", () => {
    const [finding] = pd158(
      project({ "supabase/config.toml": "[api]\nport = 54321\n" }),
      rls,
    );
    expect(finding?.message).toContain(
      "(the default when api.schemas is unset)",
    );
  });

  it("passes a config without graphql_public and a project without PermDock policies", () => {
    expect(
      pd158(
        project({ "supabase/config.toml": '[api]\nschemas = ["public"]\n' }),
        rls,
      ),
    ).toStrictEqual([]);
    expect(
      pd158(
        project({
          "supabase/config.toml": '[api]\nschemas = ["graphql_public"]\n',
        }),
        {},
      ),
    ).toStrictEqual([]);
    expect(
      pd158(
        project({
          "supabase/config.jsonc":
            '{ "api": { "schemas": ["graphql_public"] } }',
        }),
        { plugins: [{ name: "rls" }] },
      ),
    ).toHaveLength(1);
  });
});
