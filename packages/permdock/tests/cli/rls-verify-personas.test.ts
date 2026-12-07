import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

import type { PermDockConfig } from "../../src/cli/types.ts";
import type { SqlCall, SqlReply } from "../fakes/sql.ts";

import { runRlsVerify } from "../../src/cli/rls/verify.ts";
import { fakeSql } from "../fakes/sql.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "./fixtures/mini-app");
const TMP = join(HERE, "../../tmp");

const temps: string[] = [];
const io = { stdout: () => undefined, stderr: () => undefined };

const own = { id: "p1", authorId: "u1", orgId: "o1", published: false };

const personas = {
  author: { id: "u1", roles: ["member"] },
  member: { id: "u2", roles: ["member"] },
  outsider: { id: "u3" },
  anon: "anonymous",
} as const;

function app(fixtures: unknown): string {
  mkdirSync(TMP, { recursive: true });
  const dir = mkdtempSync(join(TMP, "verify-personas-"));
  temps.push(dir);
  cpSync(FIXTURE, dir, { recursive: true });
  writeFileSync(join(dir, "rls.fixtures.json"), JSON.stringify(fixtures));
  return dir;
}

function config(): PermDockConfig {
  return { policy: "./src/policy.ts", rls: { verify: { personas } } };
}

/** The database's answer to each fixture statement, by the bound subject. */
function database(
  allowed: (subject: string | undefined, call: SqlCall) => boolean,
): { readonly reply: (call: SqlCall) => SqlReply | undefined } {
  let subject: string | undefined;
  return {
    reply: (call) => {
      if (call.sql === 'set local role "anon"') {
        subject = undefined;
      }
      if (call.values[0] === "request.jwt.claims") {
        subject = String(JSON.parse(String(call.values[1])).sub);
      }
      if (!/^(select "id"|update|insert|delete)/u.test(call.sql)) {
        return undefined;
      }
      return { rows: allowed(subject, call) ? [{ id: "p1" }] : [] };
    },
  };
}

describe("rls verify with rls.verify.personas", () => {
  afterEach(() => {
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  const fixtures = [
    {
      subject: personas.author,
      row: own,
      action: "post.update",
      personas: { author: "granted", outsider: "denied", anon: "denied" },
    },
    { subject: personas.member, row: own, action: "post.read" },
  ];

  it("runs every fixture as each persona and prints the access matrix", async () => {
    const answer = database(
      (subject, call) =>
        subject === "u1" ||
        (subject === "u2" && call.sql.startsWith('select "id"')),
    );
    const sql = fakeSql(answer.reply);
    const outcome = await runRlsVerify({
      cwd: app(fixtures),
      config: config(),
      db: "postgres://fake",
      format: "node",
      io,
      connect: sql.connect,
    });
    expect(outcome.code).toBe(0);
    expect(outcome.output.split("\n")).toStrictEqual([
      "verified 10 fixture(s) in-process and against the database",
      "access matrix (in process; a parity-mismatch finding marks a cell the database decides differently):",
      "  post.update p1: author granted, member denied, outsider denied, anon denied",
      "  post.read p1: author granted, member granted, outsider denied, anon denied",
    ]);
    expect(
      sql.statements().filter((text) => text === 'set local role "anon"'),
    ).toHaveLength(2);
  });

  it("fails when a persona's stated outcome or the database disagrees with can()", async () => {
    const leaky = database((subject) => subject !== "u3");
    const outcome = await runRlsVerify({
      cwd: app([
        { ...fixtures[0], personas: { member: "granted", anon: "denied" } },
      ]),
      config: config(),
      db: "postgres://fake",
      format: "node",
      io,
      connect: fakeSql(leaky.reply).connect,
    });
    expect(outcome.code).toBe(1);
    expect(outcome.output).toContain(
      "post.update as member: in-process denied, expected granted",
    );
    expect(outcome.output).toContain(
      "post.update: in-process denied, database allowed [parity-mismatch:post.update:anon/p1]",
    );
  });

  it("refuses a fixture that names an undeclared persona", async () => {
    await expect(
      runRlsVerify({
        cwd: app([{ ...fixtures[0], personas: { admin: "granted" } }]),
        config: config(),
        format: "node",
        io,
      }),
    ).rejects.toThrow(
      "fixture 0 names persona admin, which rls.verify.personas does not declare",
    );
  });

  it("writes one pgTAP check per persona, the anonymous one as anon without claims", async () => {
    const cwd = app(fixtures.slice(0, 1));
    const outcome = await runRlsVerify({
      cwd,
      config: config(),
      format: "pgtap",
      out: "rls.test.sql",
      io,
    });
    expect(outcome.code).toBe(0);
    const script = readFileSync(join(cwd, "rls.test.sql"), "utf8");
    expect(script).toContain("select plan(5);");
    const anon = script.slice(script.lastIndexOf("-- fixture 4"));
    expect(anon).toContain('set local role "anon";');
    expect(anon).not.toContain("request.jwt.claims");
    expect(anon).toContain("'denied'");
  });
});
