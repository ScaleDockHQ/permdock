import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { startPostgres } from "./support/postgres.ts";
import { rlsGenerate } from "./support/rls.ts";

/**
 * The folder expression the generated Storage policies use in place of
 * `(storage.foldername(name))[n]`: the same value for every name, null when the
 * name has fewer folders, without the PL/pgSQL call per row.
 */
const HERE = dirname(fileURLToPath(import.meta.url));
const PROJECT = join(HERE, "../fixtures/realtime-storage");

/** `storage.foldername` as Storage v1.103 defines it. */
const SETUP = `
create schema storage;
create function storage.foldername(name text) returns text[] language plpgsql immutable as $$
declare _parts text[];
begin
  select string_to_array(name, '/') into _parts;
  return _parts[1:array_length(_parts, 1) - 1];
end
$$;
create table storage.objects (id bigserial primary key, name text not null);
insert into storage.objects (name) values
  (''), ('root.txt'), ('a/b.txt'), ('a/b/'), ('a//c'), ('/x'), ('a/b/c/d.txt'), ('a/'), ('//');
`;

describe("Storage folder expression", () => {
  const dir = mkdtempSync(join(tmpdir(), "permdock-storage-folder-"));
  let db: Postgres | undefined;
  let generated = "";

  beforeAll(async () => {
    db = await startPostgres([SETUP]);
    const out = join(dir, "rls.sql");
    const result = await rlsGenerate(["--target", "sql", "--out", out], {
      cwd: PROJECT,
    });
    if (result.code !== 0) {
      throw new Error(`generate: ${result.stdout}${result.stderr}`);
    }
    generated = readFileSync(out, "utf8");
  }, 300_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await db?.stop();
  });

  it("writes no storage.foldername call", () => {
    expect(generated).toContain('on "storage"."objects"');
    expect(generated).not.toContain("storage.foldername");
  });

  it("returns what storage.foldername returns for every folder of every name", async () => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    const expression =
      /\(case when length\(name\) - length\(replace\(name, '\/', ''\)\) >= 1 then split_part\(name, '\/', 1\) end\)/u.exec(
        generated,
      )?.[0];
    expect(expression).toBeDefined();
    const generic = (expression ?? "").replaceAll("1", "k");
    const result = await db.admin.query<{ readonly differ: string }>(
      `select count(*)::text as differ
       from storage.objects, generate_series(1, 4) as k
       where (storage.foldername(name))[k] is distinct from ${generic}`,
    );
    expect(result.rows[0]?.differ).toBe("0");
  });
});
