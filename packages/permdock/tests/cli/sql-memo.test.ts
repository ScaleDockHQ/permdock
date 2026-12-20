import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import type { SqlFactsReader } from "../../src/cli/sql/memo.ts";

import { parseSqlFile } from "../../src/cli/sql/ast.ts";
import {
  cachedFacts,
  sqlFacts,
  sqlFileFacts,
  withSqlMemo,
} from "../../src/cli/sql/memo.ts";
import { statementRanges } from "../../src/cli/sql/statements.ts";

const dirs: string[] = [];

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "permdock-sql-memo-"));
  dirs.push(dir);
  return dir;
}

/** A reader that counts its reads: the statement kinds of a text. */
function kindsReader(): SqlFactsReader<readonly string[]> & {
  readonly reads: () => number;
} {
  let reads = 0;
  return {
    name: "test-kinds",
    version: 1,
    read: async (text) => {
      reads += 1;
      return (await parseSqlFile(text)).map((node) => node.kind);
    },
    revive: (value) =>
      Array.isArray(value) &&
      value.every((item: unknown) => typeof item === "string")
        ? value
        : undefined,
    reads: () => reads,
  };
}

const SQL = "create table t (id int);\ncreate policy p on t using (true);";

describe("the SQL memo", () => {
  afterEach(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  describe(withSqlMemo, () => {
    it("parses a text once inside a run and again outside one", async () => {
      const [first, second] = await withSqlMemo({}, async () => [
        await parseSqlFile(SQL),
        await parseSqlFile(SQL),
      ]);
      expect(second).toBe(first);
      expect(await parseSqlFile(SQL)).not.toBe(await parseSqlFile(SQL));
    });

    it("lets a nested run join the outer one", async () => {
      const [outer, inner] = await withSqlMemo({}, async () => [
        await parseSqlFile(SQL),
        await withSqlMemo({}, () => parseSqlFile(SQL)),
      ]);
      expect(inner).toBe(outer);
    });

    it("shares one rejection for a text the parser refuses", async () => {
      await withSqlMemo({}, async () => {
        const first = parseSqlFile("create tabel t;");
        await expect(first).rejects.toThrow(/syntax error/u);
        expect(parseSqlFile("create tabel t;")).toBe(first);
      });
    });
  });

  describe(statementRanges, () => {
    it("splits a text once inside a run", async () => {
      const [first, second] = await withSqlMemo({}, () =>
        Promise.resolve([statementRanges(SQL), statementRanges(SQL)]),
      );
      expect(first).toHaveLength(2);
      expect(second).toBe(first);
      expect(statementRanges(SQL)).not.toBe(statementRanges(SQL));
    });
  });

  describe(sqlFacts, () => {
    it("reads facts once per run without a cache directory", async () => {
      const reader = kindsReader();
      await withSqlMemo({}, async () => {
        expect(await sqlFacts(reader, SQL)).toStrictEqual([
          "CreateStmt",
          "CreatePolicyStmt",
        ]);
        await sqlFacts(reader, SQL);
      });
      await withSqlMemo({}, () => sqlFacts(reader, SQL));
      expect(reader.reads()).toBe(2);
    });

    it("keeps facts on disk for the next run, keyed on the text", async () => {
      const cacheDir = tempDir();
      const reader = kindsReader();
      await withSqlMemo({ cacheDir }, () => sqlFacts(reader, SQL));
      expect(
        await withSqlMemo({ cacheDir }, () => sqlFacts(reader, SQL)),
      ).toStrictEqual(["CreateStmt", "CreatePolicyStmt"]);
      expect(reader.reads()).toBe(1);
      await withSqlMemo({ cacheDir }, () =>
        sqlFacts(reader, "create table u (id int);"),
      );
      expect(reader.reads()).toBe(2);
    });

    it("reads the text again when the stored facts do not revive", async () => {
      const cacheDir = tempDir();
      const reader = kindsReader();
      await withSqlMemo({ cacheDir }, () => sqlFacts(reader, SQL));
      const [version] = readdirSync(join(cacheDir, "sql-facts"));
      const dir = join(cacheDir, "sql-facts", version ?? "", "test-kinds-1");
      for (const file of readdirSync(dir)) {
        writeFileSync(join(dir, file), "{ not json");
      }
      expect(
        await withSqlMemo({ cacheDir }, () => sqlFacts(reader, SQL)),
      ).toStrictEqual(["CreateStmt", "CreatePolicyStmt"]);
      expect(reader.reads()).toBe(2);
    });

    it("calls the reader every time outside a run", async () => {
      const reader = kindsReader();
      await sqlFacts(reader, SQL);
      await sqlFacts(reader, SQL);
      expect(reader.reads()).toBe(2);
    });
  });

  describe(cachedFacts, () => {
    it("separates kinds that share a key, and versions of one kind", async () => {
      const cacheDir = tempDir();
      const kind = (name: string, version: number) => ({
        name,
        version,
        revive: (value: unknown) =>
          typeof value === "string" ? value : undefined,
      });
      const value = (name: string, version: number): Promise<string> =>
        withSqlMemo({ cacheDir }, () =>
          cachedFacts(kind(name, version), "key", () =>
            Promise.resolve(`${name}@${String(version)}`),
          ),
        );
      expect(await value("a", 1)).toBe("a@1");
      expect(await value("b", 1)).toBe("b@1");
      expect(await value("a", 2)).toBe("a@2");
      expect(await value("a", 1)).toBe("a@1");
    });

    it("packs entries for a kind into one manifest.json file", async () => {
      const cacheDir = tempDir();
      const reader = kindsReader();
      await withSqlMemo({ cacheDir }, async () => {
        await sqlFacts(reader, "create table a (id int);");
        await sqlFacts(reader, "create table b (id int);");
        await sqlFacts(reader, "create table c (id int);");
      });
      const [version] = readdirSync(join(cacheDir, "sql-facts"));
      const dir = join(cacheDir, "sql-facts", version ?? "", "test-kinds-1");
      expect(readdirSync(dir)).toStrictEqual(["manifest.json"]);
    });

    it("skips reading a disk file when its stat stamp matches the manifest", async () => {
      const cacheDir = tempDir();
      const file = join(tempDir(), "schema.sql");
      writeFileSync(file, "create table a (id int);");
      const reader = kindsReader();
      expect(
        await withSqlMemo({ cacheDir }, () => sqlFileFacts(reader, file)),
      ).toStrictEqual(["CreateStmt"]);
      expect(reader.reads()).toBe(1);

      expect(
        await withSqlMemo({ cacheDir }, () => sqlFileFacts(reader, file)),
      ).toStrictEqual(["CreateStmt"]);
      expect(reader.reads()).toBe(1);

      writeFileSync(
        file,
        "create table a (id int);\ncreate policy p on a using (true);",
      );
      expect(
        await withSqlMemo({ cacheDir }, () => sqlFileFacts(reader, file)),
      ).toStrictEqual(["CreateStmt", "CreatePolicyStmt"]);
      expect(reader.reads()).toBe(2);
    });
  });
});
