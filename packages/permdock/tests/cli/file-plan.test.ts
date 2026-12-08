import { execFileSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import {
  applyFiles,
  dirtyFiles,
  fileSummary,
  planFiles,
  refuseDirty,
} from "../../src/cli/core/files.ts";
import { run } from "../../src/cli/core/run.ts";
import {
  tempPathFor,
  tempTarget,
  writeFileEnsuringDir,
} from "../../src/cli/files.ts";

const FIXTURE = join(import.meta.dirname, "fixtures/mini-app");
const dirs: string[] = [];

function dir(): string {
  const path = mkdtempSync(join(tmpdir(), "permdock-plan-"));
  dirs.push(path);
  return path;
}

function git(cwd: string, ...args: string[]): void {
  execFileSync("git", args, { cwd, stdio: "ignore" });
}

function repo(): string {
  const cwd = dir();
  git(cwd, "init", "-q");
  git(cwd, "config", "user.email", "test@permdock.test");
  git(cwd, "config", "user.name", "test");
  writeFileSync(join(cwd, "a.ts"), "one\n");
  git(cwd, "add", ".");
  git(cwd, "commit", "-qm", "init");
  return cwd;
}

describe("file plan", () => {
  afterEach(() => {
    for (const path of dirs.splice(0)) {
      chmodSync(path, 0o755);
      rmSync(path, { recursive: true, force: true });
    }
  });

  describe(applyFiles, () => {
    it("creates, updates and leaves unchanged files, and plans without writing under dryRun", () => {
      const cwd = dir();
      writeFileSync(join(cwd, "same.txt"), "same");
      writeFileSync(join(cwd, "old.txt"), "old");
      const files = [
        { path: "nested/new.txt", text: "new" },
        { path: "old.txt", text: "changed" },
        { path: "same.txt", text: "same" },
      ];
      const planned = applyFiles(cwd, files, { dryRun: true });
      expect(planned).toStrictEqual([
        { path: "nested/new.txt", outcome: "created" },
        { path: "old.txt", outcome: "updated" },
        { path: "same.txt", outcome: "unchanged" },
      ]);
      expect(existsSync(join(cwd, "nested/new.txt"))).toBe(false);
      expect(fileSummary(planned, true)).toBe(
        "Would create nested/new.txt\nWould update old.txt\nUnchanged same.txt",
      );

      expect(applyFiles(cwd, files)).toStrictEqual(planned);
      expect(readFileSync(join(cwd, "nested/new.txt"), "utf8")).toBe("new");
      expect(readFileSync(join(cwd, "old.txt"), "utf8")).toBe("changed");
      expect(planFiles(cwd, files).map((file) => file.outcome)).toStrictEqual([
        "unchanged",
        "unchanged",
        "unchanged",
      ]);
      expect(
        readdirSync(cwd).filter((name) => name.endsWith(".tmp")),
      ).toStrictEqual([]);
    });

    it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
      "writes nothing when one file cannot be staged",
      () => {
        const cwd = dir();
        mkdirSync(join(cwd, "locked"));
        chmodSync(join(cwd, "locked"), 0o555);
        expect(() =>
          applyFiles(cwd, [
            { path: "first.txt", text: "1" },
            { path: "locked/second.txt", text: "2" },
          ]),
        ).toThrow(expect.objectContaining({ code: "failed" }));
        chmodSync(join(cwd, "locked"), 0o755);
        expect(readdirSync(cwd)).toStrictEqual(["locked"]);
      },
    );
  });

  describe("duplicate targets", () => {
    it("writes a target planned twice with the same bytes once", () => {
      const cwd = dir();
      const files = [
        { path: "hook.sql", text: "select 1;\n" },
        { path: "./hook.sql", text: "select 1;\n" },
      ];
      expect(applyFiles(cwd, files).map((file) => file.outcome)).toStrictEqual([
        "created",
        "created",
      ]);
      expect(readdirSync(cwd)).toStrictEqual(["hook.sql"]);
    });

    it("refuses a target planned twice with different bytes and writes nothing", () => {
      const cwd = dir();
      expect(() =>
        applyFiles(cwd, [
          { path: "first.txt", text: "1" },
          { path: "hook.sql", text: "a" },
          { path: "hook.sql", text: "b" },
        ]),
      ).toThrow(/two outputs write hook\.sql/u);
      expect(readdirSync(cwd)).toStrictEqual([]);
    });

    it("gives every staged write its own temp name", () => {
      const first = tempPathFor("/x/hook.sql");
      const second = tempPathFor("/x/hook.sql");
      expect(first).not.toBe(second);
      expect(tempTarget(first)).toBe("/x/hook.sql");
      expect(tempTarget("/x/hook.sql")).toBeUndefined();
    });
  });

  describe(refuseDirty, () => {
    it("names the files with uncommitted changes and points at --dry-run and --force", () => {
      const cwd = repo();
      expect(dirtyFiles(cwd, ["a.ts"])).toStrictEqual([]);
      writeFileSync(join(cwd, "a.ts"), "two\n");
      expect(dirtyFiles(cwd, ["a.ts"])).toStrictEqual(["a.ts"]);
      expect(() =>
        refuseDirty({
          command: "codemod",
          invocation: "codemod manager-chain",
          cwd,
          paths: ["a.ts"],
          force: false,
        }),
      ).toThrow(
        expect.objectContaining({
          kind: "failed",
          code: "file_conflict",
          next: [
            {
              when: "to see the changes first",
              command: "permdock codemod manager-chain --dry-run",
            },
            {
              when: "to rewrite anyway",
              command: "permdock codemod manager-chain --force",
            },
          ],
        }),
      );
      expect(() =>
        refuseDirty({
          command: "codemod",
          invocation: "codemod manager-chain",
          cwd,
          paths: ["a.ts"],
          force: true,
        }),
      ).not.toThrow();
    });

    it("treats a directory outside git as clean", () => {
      const cwd = dir();
      writeFileSync(join(cwd, "a.ts"), "x");
      expect(dirtyFiles(cwd, ["a.ts"])).toStrictEqual([]);
    });
  });

  describe("catalog --out", () => {
    it("writes the export and checks it, ignoring generatedAt", async () => {
      const cwd = dir();
      cpSync(FIXTURE, cwd, { recursive: true });
      const wrote = await run(["catalog", "--out", "exported.json"], { cwd });
      expect(wrote).toMatchObject({
        code: 0,
        stdout: "Created exported.json\n",
      });
      const checked = await run(
        ["catalog", "--out", "exported.json", "--check"],
        { cwd },
      );
      expect(checked).toMatchObject({
        code: 0,
        stdout: "exported.json is up to date\n",
      });
      writeFileSync(join(cwd, "exported.json"), "{}");
      const stale = await run(
        ["catalog", "--out", "exported.json", "--check"],
        { cwd },
      );
      expect(stale).toMatchObject({
        code: 1,
        stdout: "catalog stale: exported.json\n",
      });
    });

    it("asks for --out with --check", async () => {
      const result = await run(["catalog", "--check"], { cwd: FIXTURE });
      expect(result).toMatchObject({
        code: 2,
        stderr: "catalog --check needs --out: the file to compare\n",
      });
    });
  });

  describe("codemod on a dirty work tree", () => {
    it("refuses with exit 1 until --force", async () => {
      const cwd = repo();
      writeFileSync(
        join(cwd, "permdock.config.ts"),
        `export default { rls: { approvals: { managers: { table: "public.employees", id: "id", reportsTo: "manager_employee_id", user: "user_id", tenant: "organization_id", active: { status: "status", inactive: ["ended"] } } } } };\n`,
      );
      writeFileEnsuringDir(
        join(cwd, "supabase/schemas/app.sql"),
        `create function app.manages_employee(p_employee uuid) returns boolean language sql stable as $$
  with recursive up as (
    select e.manager_employee_id as id from public.employees e where e.id = p_employee
    union all
    select e.manager_employee_id from up join public.employees e on e.id = up.id
  )
  select exists (select 1 from up join public.employees b on b.id = up.id where b.user_id = auth.uid() and b.status <> 'ended')
$$;
create policy leave_read on public.leave for select using (app.manages_employee(employee_id));
`,
      );
      const refused = await run(["codemod", "manager-chain"], { cwd });
      expect(refused.code).toBe(1);
      expect(refused.stderr).toContain(
        "codemod rewrites files with uncommitted changes: supabase/schemas/app.sql",
      );
      expect(refused.stderr).toContain(
        "permdock codemod manager-chain --force",
      );
      const forced = await run(["codemod", "manager-chain", "--force"], {
        cwd,
      });
      expect(forced.code).toBe(0);
    });

    it("replaces a file by renaming a temp file over it", () => {
      const cwd = dir();
      const target = join(cwd, "nested", "out.sql");
      writeFileEnsuringDir(target, "select 1;\n");
      expect(readFileSync(target, "utf8")).toBe("select 1;\n");
      expect(
        readdirSync(join(cwd, "nested")).some((name) => name.endsWith(".tmp")),
      ).toBe(false);
      writeFileEnsuringDir(target, "select 2;\n");
      expect(readFileSync(target, "utf8")).toBe("select 2;\n");
    });

    it("writes a character device in place instead of renaming over it", () => {
      const cwd = dir();
      const applied = applyFiles(cwd, [
        { path: "/dev/null", text: "select 1;\n" },
      ]);
      expect(applied).toStrictEqual([
        { path: "/dev/null", outcome: "updated" },
      ]);
    });
  });
});
