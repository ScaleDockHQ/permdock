import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

import type {
  ShadowDelta,
  ShadowId,
  ShadowPgDelta,
} from "../../src/cli/rls/verify-shadow.ts";

import {
  detectPgliteUnsupportedFeatures,
  rehearseShadow,
  smokeTestPglite,
  verifyShadow,
} from "../../src/cli/rls/verify-shadow.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const TMP = join(HERE, "../../tmp");

const temps: string[] = [];

function app(): string {
  mkdirSync(TMP, { recursive: true });
  const dir = mkdtempSync(join(TMP, "verify-shadow-"));
  temps.push(dir);
  mkdirSync(join(dir, "supabase/schemas"), { recursive: true });
  writeFileSync(
    join(dir, "supabase/schemas/app.sql"),
    "create table public.notes (id uuid primary key);\n",
  );
  writeFileSync(
    join(dir, "supabase/schemas/permdock.sql"),
    "create schema if not exists permdock;\n",
  );
  return dir;
}

const POLICY: ShadowId = {
  kind: "policy",
  schema: "public",
  table: "notes",
  name: "permdock_notes_select",
};
const HELPER: ShadowId = {
  kind: "function",
  schema: "permdock",
  name: "can",
  args: ["text"],
};

type Planned = {
  readonly files: readonly { readonly name: string; readonly sql: string }[];
  readonly options: Readonly<Record<string, unknown>>;
  readonly target: unknown;
  readonly shadow: unknown;
};

function fakeDelta(
  deltas: readonly ShadowDelta[],
  diagnostics: readonly {
    readonly code: string;
    readonly severity: "error" | "warning" | "info";
    readonly message: string;
  }[] = [],
): ShadowPgDelta & {
  readonly planned: Planned[];
  readonly provisioned: string[];
  readonly cleaned: string[];
} {
  const planned: Planned[] = [];
  const provisioned: string[] = [];
  const cleaned: string[] = [];
  return {
    planned,
    provisioned,
    cleaned,
    supabaseProfile: { id: "supabase" },
    rawProfile: { id: "raw" },
    encodeId: (id) =>
      [id.kind, id.schema, id.table, id.name, ...(id.args ?? [])]
        .filter((part) => part !== undefined && part !== null)
        .join(":"),
    isBlockingDiagnostic: (item) => item.severity === "error",
    provisionCoLocatedShadow: (url) => {
      provisioned.push(url);
      return Promise.resolve({
        url: `${url}_shadow`,
        cleanup: () => {
          cleaned.push(url);
          return Promise.resolve();
        },
      });
    },
    planSchemaFiles: (target, shadow, files, options) => {
      planned.push({ files, options, target, shadow });
      return Promise.resolve({
        plan: { deltas: [...deltas] },
        loadDiagnostics: [...diagnostics],
        targetDiagnostics: [],
        driftDiagnostics: [],
      });
    },
  };
}

function pools(): {
  readonly open: (url: string) => Promise<{ end: () => Promise<void> }>;
  readonly opened: string[];
  readonly ended: string[];
} {
  const opened: string[] = [];
  const ended: string[] = [];
  return {
    opened,
    ended,
    open: (url) => {
      opened.push(url);
      return Promise.resolve({
        end: () => {
          ended.push(url);
          return Promise.resolve();
        },
      });
    },
  };
}

describe("rls verify --shadow", () => {
  afterEach(() => {
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  const base = {
    config: { policy: "./src/policy.ts" },
    db: "postgres://live/app",
    schema: "permdock",
    policies: [{ table: "public.notes", name: "permdock_notes_select" }],
    ignore: [],
  };

  it("reports PermDock objects that differ and leaves the app's objects out", async () => {
    const delta = fakeDelta([
      {
        verb: "set",
        id: POLICY,
        attr: "qual",
        from: "true",
        to: "permdock.can('notes:read')",
      },
      {
        verb: "add",
        fact: { id: { kind: "acl", target: HELPER, grantee: "authenticated" } },
      },
      {
        verb: "remove",
        fact: {
          id: {
            kind: "function",
            schema: "public",
            name: "bsb_access_notes",
            args: [],
          },
        },
      },
      {
        verb: "set",
        id: { kind: "column", schema: "public", table: "notes", name: "id" },
        attr: "type",
        from: "int",
        to: "uuid",
      },
      {
        verb: "add",
        fact: {
          id: {
            kind: "policy",
            schema: "public",
            table: "notes",
            name: "hand_written",
          },
        },
      },
    ]);
    const pool = pools();
    const result = await verifyShadow({
      ...base,
      cwd: app(),
      shadow: "postgres://shadow/empty",
      loadDelta: () => Promise.resolve(delta),
      openPool: pool.open,
    });
    expect(result.code).toBe(1);
    expect(result.output).toContain(
      'policy:public:notes:permdock_notes_select: qual is "true" in the database and "permdock.can(\'notes:read\')" in the schema files',
    );
    expect(result.output).toContain(
      "[shadow-differs:public.notes:policy:public:notes:permdock_notes_select#qual]",
    );
    expect(result.output).toContain("[shadow-missing:permdock:acl]");
    expect(result.output).toContain(
      "function:public:bsb_access_notes is in the database and not in the schema files",
    );
    expect(result.output).not.toContain("hand_written");
    expect(result.output).not.toContain("type is");
    expect(delta.planned[0]?.files.map((file) => file.name)).toStrictEqual([
      "supabase/schemas/app.sql",
      "supabase/schemas/permdock.sql",
    ]);
    expect(delta.planned[0]?.options["profile"]).toStrictEqual({
      id: "supabase",
    });
    expect(pool.opened).toStrictEqual([
      "postgres://live/app",
      "postgres://shadow/empty",
    ]);
    expect(pool.ended.toSorted()).toStrictEqual(pool.opened.toSorted());
    expect(delta.provisioned).toStrictEqual([]);
  });

  it("passes when PermDock's objects match", async () => {
    const result = await verifyShadow({
      ...base,
      cwd: app(),
      shadow: "postgres://shadow/empty",
      loadDelta: () => Promise.resolve(fakeDelta([])),
      openPool: pools().open,
    });
    expect(result.code).toBe(0);
    expect(result.output).toContain(
      "loaded 2 schema file(s) into the shadow: PermDock's policies, functions and grants match the database",
    );
  });

  it("provisions a shadow on the database's cluster for --shadow stack and drops it", async () => {
    const delta = fakeDelta([]);
    const pool = pools();
    const result = await verifyShadow({
      ...base,
      cwd: app(),
      shadow: "stack",
      loadDelta: () => Promise.resolve(delta),
      openPool: pool.open,
    });
    expect(result.code).toBe(0);
    expect(delta.provisioned).toStrictEqual(["postgres://live/app"]);
    expect(delta.cleaned).toStrictEqual(["postgres://live/app"]);
    expect(pool.opened).toContain("postgres://live/app_shadow");
    expect(delta.planned[0]?.options["seedAssumedSchemas"]).toBe(true);
  });

  it("stops with the load diagnostics when the files do not load", async () => {
    const result = await verifyShadow({
      ...base,
      cwd: app(),
      shadow: "postgres://shadow/empty",
      loadDelta: () =>
        Promise.resolve(
          fakeDelta(
            [],
            [
              {
                code: "load-failed",
                severity: "error",
                message: 'relation "auth.users" does not exist',
              },
            ],
          ),
        ),
      openPool: pools().open,
    });
    expect(result.code).toBe(2);
    expect(result.output).toContain('relation "auth.users" does not exist');
  });

  it("lists only the blocking diagnostics", async () => {
    const result = await verifyShadow({
      ...base,
      cwd: app(),
      shadow: "postgres://shadow/empty",
      loadDelta: () =>
        Promise.resolve(
          fakeDelta(
            [],
            [
              {
                code: "load-failed",
                severity: "error",
                message: 'relation "auth.users" does not exist',
              },
              {
                code: "unsupported-statement",
                severity: "warning",
                message: "comment on extension skipped",
              },
            ],
          ),
        ),
      openPool: pools().open,
    });
    expect(result.code).toBe(2);
    expect(result.output).toContain("load-failed");
    expect(result.output).not.toContain("unsupported-statement");
  });

  it("goes on when the diagnostics block nothing", async () => {
    const result = await verifyShadow({
      ...base,
      cwd: app(),
      shadow: "postgres://shadow/empty",
      loadDelta: () =>
        Promise.resolve(
          fakeDelta(
            [],
            [
              {
                code: "unsupported-statement",
                severity: "warning",
                message: "comment on extension skipped",
              },
            ],
          ),
        ),
      openPool: pools().open,
    });
    expect(result.code).toBe(0);
  });

  it("names the package when pg-delta is not installed", async () => {
    const result = await verifyShadow({
      ...base,
      cwd: app(),
      shadow: "postgres://shadow/empty",
      loadDelta: () => Promise.resolve(undefined),
      openPool: pools().open,
    });
    expect(result.code).toBe(2);
    expect(result.output).toContain("@supabase/pg-delta");
  });

  it("names the release when the installed pg-delta is older", async () => {
    const result = await verifyShadow({
      ...base,
      cwd: app(),
      shadow: "postgres://shadow/empty",
      loadDelta: () => Promise.resolve("outdated"),
      openPool: pools().open,
    });
    expect(result.code).toBe(2);
    expect(result.output).toContain("1.0.0-alpha.62 or later");
  });

  it("needs the pg-delta schema directory", async () => {
    const result = await verifyShadow({
      ...base,
      config: {
        policy: "./src/policy.ts",
        supabase: { schemas: "migrations" },
      },
      cwd: app(),
      shadow: "postgres://shadow/empty",
      loadDelta: () => Promise.resolve(fakeDelta([])),
      openPool: pools().open,
    });
    expect(result.code).toBe(2);
    expect(result.output).toContain("supabase.schemas");
  });

  describe("rehearseShadow (disposable local rehearsal)", () => {
    it("loads proposed schema, runs fixtures, verifies second diff is empty and cleans up", async () => {
      const steps: string[] = [];
      let planCalls = 0;
      const delta: ShadowPgDelta = {
        ...fakeDelta([]),
        planSchemaFiles: () => {
          planCalls += 1;
          steps.push(`plan:${String(planCalls)}`);
          return Promise.resolve({
            plan: {
              deltas:
                planCalls === 1 ? [{ verb: "add", fact: { id: POLICY } }] : [],
            },
            loadDiagnostics: [],
            targetDiagnostics: [],
            driftDiagnostics: [],
          });
        },
      };
      const cleaned: string[] = [];
      const pool = pools();

      const result = await rehearseShadow({
        ...base,
        cwd: app(),
        loadDelta: () => Promise.resolve(delta),
        openPool: pool.open,
        provisionDisposable: (baseUrl, label) => {
          steps.push(`provision:${label}`);
          return Promise.resolve({
            url: `${baseUrl}_${label}`,
            cleanup: () => {
              cleaned.push(label);
              return Promise.resolve();
            },
          });
        },
        applySchema: (_p, files) => {
          steps.push(`apply:${String(files.length)}`);
          return Promise.resolve();
        },
        runFixtures: () => {
          steps.push("fixtures");
          return Promise.resolve({ ok: true });
        },
      });

      expect(result).toMatchObject({
        ok: true,
        code: 0,
        loadedFiles: 2,
        fixtureFailures: [],
        secondDiffFindings: [],
      });
      expect(steps).toStrictEqual([
        "provision:rehearsal",
        "provision:load-shadow",
        "plan:1",
        "apply:2",
        "fixtures",
        "provision:second-diff",
        "plan:2",
      ]);
      expect(cleaned).toStrictEqual([
        "second-diff",
        "load-shadow",
        "rehearsal",
      ]);
      expect(pool.ended).toHaveLength(3);
    });

    it("fails when fixtures fail or the second diff is non-empty", async () => {
      let planCalls = 0;
      const delta: ShadowPgDelta = {
        ...fakeDelta([]),
        planSchemaFiles: () => {
          planCalls += 1;
          return Promise.resolve({
            plan: {
              deltas:
                planCalls === 2
                  ? [
                      {
                        verb: "set",
                        id: POLICY,
                        attr: "qual",
                        from: "false",
                        to: "true",
                      },
                    ]
                  : [],
            },
            loadDiagnostics: [],
            targetDiagnostics: [],
            driftDiagnostics: [],
          });
        },
      };

      const result = await rehearseShadow({
        ...base,
        cwd: app(),
        loadDelta: () => Promise.resolve(delta),
        openPool: pools().open,
        runFixtures: () =>
          Promise.resolve({
            ok: false,
            failures: ["tenant isolation fixture failed"],
          }),
      });

      expect(result.ok).toBe(false);
      expect(result.code).toBe(1);
      expect(result.fixtureFailures).toStrictEqual([
        "tenant isolation fixture failed",
      ]);
      expect(result.secondDiffFindings).toHaveLength(1);
      expect(result.output).toContain("tenant isolation fixture failed");
      expect(result.output).toContain("second-diff:");
    });
  });

  describe("smokeTestPglite (@supabase/lite)", () => {
    it("refuses SQLite drivers and never treats SQLite as an RLS target", async () => {
      const dir = app();
      writeFileSync(
        join(dir, "supabase/config.toml"),
        '[db]\ndriver = "sqlite"\n',
      );
      let loaded = false;
      const result = await smokeTestPglite({
        cwd: dir,
        config: {},
        loadLite: () => {
          loaded = true;
          return Promise.resolve(undefined);
        },
      });
      expect(loaded).toBe(false);
      expect(result).toMatchObject({
        ok: false,
        status: "unsupported",
        executedFiles: 0,
        unsupportedFeatures: ["sqlite-driver:sqlite"],
      });
      expect(result.output).toContain("never an RLS target");
    });

    it("identifies unsupported platform features and skips cleanly when @supabase/lite is absent", async () => {
      const files = [
        {
          name: "supabase/schemas/extras.sql",
          sql: [
            "create extension if not exists pg_cron;",
            "create extension if not exists pg_net;",
            "alter publication supabase_realtime add table public.notes;",
            "grant execute on function permdock.hook() to supabase_auth_admin;",
          ].join("\n"),
        },
      ];
      expect(detectPgliteUnsupportedFeatures(files)).toStrictEqual([
        "hosted_auth_admin",
        "pg_cron",
        "pg_net",
        "supabase_realtime_publication",
      ]);

      const skipped = await smokeTestPglite({
        cwd: app(),
        config: {},
        files,
        loadLite: () => Promise.resolve(undefined),
      });
      expect(skipped).toMatchObject({
        ok: false,
        status: "skipped",
        executedFiles: 0,
        unsupportedFeatures: [
          "hosted_auth_admin",
          "pg_cron",
          "pg_net",
          "supabase_realtime_publication",
        ],
      });
    });

    it("runs SQL files and smoke queries against an injected @supabase/lite runner and closes it", async () => {
      const executed: string[] = [];
      let closed = false;
      const result = await smokeTestPglite({
        cwd: app(),
        config: {},
        files: [
          {
            name: "supabase/schemas/app.sql",
            sql: "create table public.notes (id uuid primary key);",
          },
          {
            name: "supabase/schemas/rls.sql",
            sql: "alter table public.notes enable row level security;",
          },
        ],
        queries: [
          {
            name: "rls-enabled",
            sql: "select relrowsecurity from pg_class where relname = 'notes'",
            assert: (rows) => rows[0]?.["relrowsecurity"] === true,
          },
        ],
        loadLite: () =>
          Promise.resolve({
            createPglite: () =>
              Promise.resolve({
                exec: (sql) => {
                  executed.push(sql);
                  return Promise.resolve();
                },
                query: () =>
                  Promise.resolve({ rows: [{ relrowsecurity: true }] }),
                close: () => {
                  closed = true;
                  return Promise.resolve();
                },
              }),
          }),
      });

      expect(result).toMatchObject({
        ok: true,
        status: "passed",
        executedFiles: 2,
        unsupportedFeatures: [],
        failures: [],
      });
      expect(executed).toHaveLength(2);
      expect(closed).toBe(true);
    });
  });
});
