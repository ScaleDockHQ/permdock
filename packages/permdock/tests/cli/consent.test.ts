import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

import {
  consentDigest,
  consentReasons,
  replayArgv,
  splitCommandLine,
} from "../../src/cli/core/consent.ts";
import { run } from "../../src/cli/core/run.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const TMP = join(HERE, "../../tmp");
const temps: string[] = [];

describe("consent", () => {
  afterAll(() => {
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  const SCRIPT = `create function app.manages_employee(p_employee uuid)
returns boolean
language sql
stable
as $$
  with recursive up as (
    select e.manager_employee_id as id from public.employees e where e.id = p_employee
    union all
    select e.manager_employee_id from up join public.employees e on e.id = up.id
  )
  select exists (select 1 from up join public.employees b on b.id = up.id where b.user_id = auth.uid() and b.status <> 'ended')
$$;

create policy leave_read on public.leave for select
  using (app.manages_employee(employee_id));
`;
  const SQL = "supabase/schemas/app.sql";

  function project(): string {
    mkdirSync(TMP, { recursive: true });
    const dir = mkdtempSync(join(TMP, "consent-"));
    temps.push(dir);
    mkdirSync(join(dir, "supabase/schemas"), { recursive: true });
    writeFileSync(join(dir, SQL), SCRIPT);
    writeFileSync(
      join(dir, "permdock.config.ts"),
      `export default {
  rls: {
    approvals: {
      managers: {
        table: "public.employees",
        id: "id",
        reportsTo: "manager_employee_id",
        user: "user_id",
        tenant: "organization_id",
        active: { status: "status", inactive: ["ended"] },
      },
    },
  },
};
`,
    );
    return dir;
  }

  function rewritten(dir: string): boolean {
    const text = readFileSync(join(dir, SQL), "utf8");
    if (text === SCRIPT) {
      return false;
    }
    expect(text).toContain("permdock.permdock_manages_row(employee_id)");
    return true;
  }

  const AGENT = { env: { PERMDOCK_AGENT: "1" } };

  function io(): {
    readonly env: Readonly<Record<string, string>>;
    readonly stdout: () => void;
    readonly stderr: () => void;
  } {
    return { ...AGENT, stdout: () => undefined, stderr: () => undefined };
  }

  describe("consent in agent mode", () => {
    it("stops a rewrite with confirmation_required and the command to run once the person agrees", async () => {
      const cwd = project();
      const result = await run(["codemod", "manager-chain"], { cwd, io: io() });
      expect(result.code).toBe(2);
      expect(result.stdout).toBe("");
      const digest = consentDigest(
        ["rewrite"],
        ["codemod", "manager-chain"],
        cwd,
      );
      expect(JSON.parse(result.stderr)).toMatchObject({
        status: "action_required",
        reason: "confirmation_required",
        userActionRequired: true,
        retryable: false,
        data: {
          digest,
          effects: ["permdock codemod edits files the project owns"],
        },
        next: [
          {
            when: "after the person agrees",
            command: `permdock codemod manager-chain --yes --effects-digest ${digest}`,
            argv: [
              "permdock",
              "codemod",
              "manager-chain",
              "--yes",
              "--effects-digest",
              digest,
            ],
          },
        ],
      });
      expect(rewritten(cwd)).toBe(false);

      const confirmed = await run(
        ["codemod", "manager-chain", "--yes", "--effects-digest", digest],
        { cwd, io: io() },
      );
      expect(confirmed).toMatchObject({ code: 0 });
      expect(rewritten(cwd)).toBe(true);
    });

    it("makes digests that never parse as a flag", () => {
      for (let i = 0; i < 500; i += 1) {
        expect(
          consentDigest(
            ["rewrite"],
            ["codemod", "manager-chain"],
            `/repo/${i}`,
          ),
        ).toMatch(/^[0-9a-f]{16}$/u);
      }
    });

    it("is not satisfied by --yes alone, the digest alone, or a digest for another command line", async () => {
      const cwd = project();
      const digest = consentDigest(
        ["rewrite"],
        ["codemod", "manager-chain"],
        cwd,
      );
      const other = consentDigest(
        ["rewrite"],
        ["codemod", "manager-chain", "sql"],
        cwd,
      );
      for (const argv of [
        ["codemod", "manager-chain", "--yes"],
        ["codemod", "manager-chain", "--effects-digest", digest],
        ["codemod", "manager-chain", "--yes", "--effects-digest", other],
      ]) {
        const result = await run(argv, { cwd, io: io() });
        expect(result.code).toBe(2);
        expect(JSON.parse(result.stderr)).toMatchObject({
          reason: "confirmation_required",
        });
      }
      const stale = await run(
        ["codemod", "manager-chain", "--yes", "--effects-digest", other],
        { cwd, io: io() },
      );
      expect(JSON.parse(stale.stderr)).toMatchObject({
        message: expect.stringContaining(
          "The --effects-digest is for another command line or directory.",
        ),
      });
      expect(rewritten(cwd)).toBe(false);
    });

    it("answers the removed --confirm with flag_renamed", async () => {
      const cwd = project();
      const result = await run(
        ["codemod", "manager-chain", "--confirm", "abc"],
        { cwd, io: io() },
      );
      expect(result.code).toBe(2);
      expect(JSON.parse(result.stderr)).toMatchObject({
        reason: "flag_renamed",
        data: {
          flag: "--confirm",
          suggestion: "--yes --effects-digest <digest>",
        },
      });
      expect(rewritten(cwd)).toBe(false);
    });

    it("asks nothing for a dry run, or outside agent mode", async () => {
      const cwd = project();
      const { code } = await run(["codemod", "manager-chain", "--dry-run"], {
        cwd,
        io: io(),
      });
      expect(code).toBe(0);
      expect(
        (
          await run(["codemod", "manager-chain", "--agent", "no"], {
            cwd,
            io: io(),
          })
        ).code,
      ).toBe(0);
      expect(rewritten(cwd)).toBe(true);
    });

    it("stops cloud push before it contacts the Cloud", async () => {
      const cwd = project();
      let called = false;
      const result = await run(["cloud", "push", "--json"], {
        cwd,
        io: {
          ...io(),
          fetch: () => {
            called = true;
            return Promise.resolve(new Response(null, { status: 201 }));
          },
        },
      });
      expect(result.code).toBe(2);
      expect(called).toBe(false);
      expect(JSON.parse(result.stderr)).toMatchObject({
        reason: "confirmation_required",
        data: { effects: ["permdock cloud push publishes to PermDock Cloud"] },
      });
    });
  });

  describe(consentReasons, () => {
    it.each([
      [["rewrite"], {}, ["rewrite"]],
      [["rewrite"], { "dry-run": true }, []],
      [["network", "cloud:write"], {}, ["cloud:write"]],
      [["files"], {}, []],
      [["files"], { force: true }, ["overwrite"]],
      [["files"], { force: true, check: true }, []],
    ] as const)("%j with %j needs %j", (effects, flags, reasons) => {
      expect(consentReasons(effects, flags)).toStrictEqual(reasons);
    });
  });

  describe(replayArgv, () => {
    it("drops --effects-digest in both spellings, before --", () => {
      expect(
        replayArgv([
          "rls",
          "verify",
          "--db-url-stdin",
          "--effects-digest=abc",
          "--tree",
        ]),
      ).toStrictEqual(["rls", "verify", "--db-url-stdin", "--tree"]);
      expect(replayArgv(["--tree", "--effects-digest", "abc"])).toStrictEqual([
        "--tree",
      ]);
      expect(replayArgv(["x", "--", "--effects-digest", "abc"])).toStrictEqual([
        "x",
        "--",
        "--effects-digest",
        "abc",
      ]);
      const hole: string[] = ["ok"];
      hole.length = 2;
      expect(replayArgv(hole)).toStrictEqual(["ok", ""]);
    });
  });

  describe(splitCommandLine, () => {
    it.each([
      [
        "permdock codemod manager-chain",
        ["permdock", "codemod", "manager-chain"],
      ],
      [
        String.raw`permdock codemod 0.5 'it'\''s'`,
        ["permdock", "codemod", "0.5", "it's"],
      ],
      [`permdock init "two words" ''`, ["permdock", "init", "two words", ""]],
      [String.raw`a\ b  c`, ["a b", "c"]],
    ])("splits %s", (line, argv) => {
      expect(splitCommandLine(line)).toStrictEqual(argv);
    });
  });
});
