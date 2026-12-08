import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import {
  analyzeInWorker,
  analyzeTopo,
} from "../../src/cli/doctor/pg-topo-facts.ts";
import { pd125, prestartPd125 } from "../../src/cli/doctor/pg-topo.ts";
import { resolveFromApp } from "../../src/cli/shared/app-peer.ts";
import { withSqlMemo } from "../../src/cli/sql/memo.ts";

const EXAMPLE = resolve(
  import.meta.dirname,
  "../../../../apps/examples/next-better-supabase",
);
const entry = resolveFromApp(EXAMPLE, "@supabase/pg-topo");
if (entry === undefined) {
  throw new Error(
    "the example resolves @supabase/pg-topo through better-supabase",
  );
}
const PG_TOPO = resolve(dirname(entry), "..");

const FILES = {
  "supabase/schemas/a.sql":
    "create table public.t (id int);\ncreate view public.v as select * from public.w;",
  "supabase/schemas/b.sql":
    "create table public.t (id int);\ncreate view public.w as select * from public.v;",
};

const dirs: string[] = [];

function project(): string {
  const cwd = mkdtempSync(join(tmpdir(), "permdock-pg-topo-worker-"));
  dirs.push(cwd);
  writeFileSync(join(cwd, "package.json"), '{ "name": "app" }');
  for (const [path, text] of Object.entries(FILES)) {
    mkdirSync(dirname(join(cwd, path)), { recursive: true });
    writeFileSync(join(cwd, path), text);
  }
  mkdirSync(join(cwd, "node_modules/@supabase"), { recursive: true });
  symlinkSync(PG_TOPO, join(cwd, "node_modules/@supabase/pg-topo"));
  return cwd;
}

describe("PD125 in a worker", () => {
  afterEach(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("returns the facts the in-process analysis returns", async () => {
    const cwd = project();
    const texts = Object.values(FILES);
    const inProcess = await analyzeTopo(cwd, texts);
    const inWorker = await analyzeInWorker(cwd, texts);
    expect(inProcess).not.toBeUndefined();
    expect(inWorker).toStrictEqual(inProcess);
  });

  it("starts the analysis before the check runs and reports the same findings", async () => {
    const cwd = project();
    const plain = await withSqlMemo({}, () => pd125({ cwd, config: {} }));
    const started = await withSqlMemo({}, async () => {
      const input = { cwd, config: {} };
      prestartPd125(input);
      return pd125(input);
    });
    expect(started).toStrictEqual(plain);
    expect(plain.map((finding) => finding.code)).toContain("PD125");
    expect(plain.length).toBeGreaterThan(1);
  });
});
