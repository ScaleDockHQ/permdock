import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import type { SupabaseHookManifest } from "../supabase/manifest.ts";
import type { StagedFiles } from "./generate/plugin.ts";
import type { SqlConnect } from "./pg.ts";
import type { DoctorFinding } from "./shared/doctor-types.ts";
import type { PermDockConfig } from "./types.ts";

import { readMemberships } from "../core/read-memberships.ts";
import { partPath, pgDeltaPath } from "./core/output-files.ts";
import { sqlFiles } from "./files.ts";
import { readTextWithStaged } from "./generate/staged.ts";
import { pgConnector } from "./pg.ts";
import { MIGRATION_DIRS } from "./shared/constants.ts";
import { resolveSchemas } from "./supabase-schemas.ts";

/** What the PD039 checks read from a manifest. */
type HelperManifest = Pick<SupabaseHookManifest, "hook" | "helpers">;

const HELPER_NAME =
  /^(?:permdock_has|permitted_[a-z][a-z0-9_]*_ids|member_[a-z][a-z0-9_]*_ids(?:_for|_of)?)$/u;

function escape(text: string): string {
  return text.replaceAll(/[.*+?^${}()|[\]\\]/gu, String.raw`\$&`);
}

/**
 * The helper functions `sql` creates in `schema`; unqualified names count for
 * `public`.
 */
function helpersDefined(sql: string, schema: string): ReadonlySet<string> {
  const qualifier =
    schema === "public"
      ? String.raw`(?:(?:"public"|public)\.)?`
      : String.raw`(?:"${escape(schema)}"|${escape(schema)})\.`;
  const create = new RegExp(
    String.raw`\bcreate\s+(?:or\s+replace\s+)?function\s+${qualifier}"?([a-z_][a-z0-9_]*)"?\s*\(`,
    "giu",
  );
  const names = new Set<string>();
  for (const match of sql.matchAll(create)) {
    const name = (match[1] ?? "").toLowerCase();
    if (HELPER_NAME.test(name)) {
      names.add(name);
    }
  }
  return names;
}

/**
 * SQL files that may hold the generated helpers: `rls.out` (else `rls.sql`; its
 * `helpers` part when it has `{part}`), pg-delta's helpers part, the SQL files
 * next to the hook, and the migration folders, not the hook itself.
 */
function helperSources(
  cwd: string,
  config: PermDockConfig,
  hookOut: string,
  helpersSchema: string,
  staged?: StagedFiles,
): readonly string[] {
  const hook = resolve(cwd, hookOut);
  const migrationRoots = config.doctor?.migrations ?? MIGRATION_DIRS;
  const files = new Set(sqlFiles(cwd, migrationRoots));
  const out = config.rls?.out ?? "rls.sql";
  const schemas = resolveSchemas(cwd, config);
  const candidates = [partPath(out, "helpers")];
  if (schemas.mode === "pg-delta" && !out.includes("{part}")) {
    candidates.push(pgDeltaPath(schemas.schemaDir, "helpers", helpersSchema));
  }
  const normalizedCandidates = new Set(
    candidates.map((candidate) =>
      candidate.replaceAll("\\", "/").replace(/^\.\//u, ""),
    ),
  );
  for (const candidate of candidates) {
    const path = resolve(cwd, candidate);
    if (path.endsWith(".sql") && existsSync(path)) {
      files.add(path);
    }
  }
  const beside = dirname(hook);
  if (existsSync(beside)) {
    for (const entry of readdirSync(beside, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith(".sql")) {
        files.add(join(beside, entry.name));
      }
    }
  }
  if (staged !== undefined) {
    const normalizedRoots = migrationRoots.map((root) =>
      root.replaceAll("\\", "/").replace(/\/$/u, ""),
    );
    for (const key of staged.keys()) {
      if (!key.endsWith(".sql")) {
        continue;
      }
      const abs = resolve(cwd, key);
      if (
        normalizedCandidates.has(key) ||
        normalizedRoots.some((root) => key.startsWith(`${root}/`)) ||
        dirname(abs) === beside
      ) {
        files.add(abs);
      }
    }
  }
  files.delete(hook);
  return [...files];
}

export function missingHelpersInFiles(
  cwd: string,
  config: PermDockConfig,
  manifest: HelperManifest,
  staged?: StagedFiles,
): readonly string[] {
  const found = new Set<string>();
  for (const file of helperSources(
    cwd,
    config,
    manifest.hook.out,
    manifest.helpers.schema,
    staged,
  )) {
    const text = readTextWithStaged(cwd, file, staged);
    if (text === undefined) {
      continue;
    }
    for (const name of helpersDefined(text, manifest.helpers.schema)) {
      found.add(name);
    }
  }
  return manifest.helpers.functions.filter((name) => !found.has(name));
}

export async function missingHelpersInDb(
  db: string,
  manifest: HelperManifest,
  connect: SqlConnect = pgConnector("permdock generate --db-url-stdin"),
): Promise<readonly string[]> {
  const client = await connect(db);
  try {
    const result = await client.query(
      `select p.proname from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where n.nspname = $1 and p.proname = any($2::text[])`,
      [manifest.helpers.schema, [...manifest.helpers.functions]],
    );
    const found = new Set(result.rows.map((row) => row["proname"]));
    return manifest.helpers.functions.filter((name) => !found.has(name));
  } finally {
    await client.end();
  }
}

export function missingHelpersMessage(
  manifest: HelperManifest,
  missing: readonly string[],
): string {
  return `PD039 schema ${manifest.helpers.schema} has no ${missing.join(", ")}: the hook's claims are read by these helpers; run permdock generate --only rls and apply its migration`;
}

/**
 * Bytes of JSON of each extra claim in the largest sample, for claims that pass
 * the budget.
 */
function oversizedClaims(
  samples: readonly unknown[],
  manifest: SupabaseHookManifest,
): readonly { readonly name: string; readonly bytes: number }[] {
  const encoder = new TextEncoder();
  const oversized: { name: string; bytes: number }[] = [];
  for (const claim of manifest.claims) {
    if (claim.source === "permdock") {
      continue;
    }
    let bytes = 0;
    for (const sample of samples) {
      if (sample === null || typeof sample !== "object") {
        continue;
      }
      // SAFETY: sample was checked to be a non-null object above; the value stays unknown.
      const value: unknown = Object.hasOwn(sample, claim.name)
        ? (sample as Readonly<Record<string, unknown>>)[claim.name]
        : undefined;
      if (value !== undefined) {
        bytes = Math.max(
          bytes,
          encoder.encode(JSON.stringify(value)).byteLength,
        );
      }
    }
    if (bytes > manifest.budget.bytes) {
      oversized.push({ name: claim.name, bytes });
    }
  }
  return oversized;
}

/** `memberships[i]` entries `subjectFromSupabase` drops, per sample index. */
function droppedMemberships(
  samples: readonly unknown[],
): readonly { readonly sample: number; readonly entries: readonly number[] }[] {
  const out: { sample: number; entries: readonly number[] }[] = [];
  for (const [index, sample] of samples.entries()) {
    if (sample === null || typeof sample !== "object") {
      continue;
    }
    // SAFETY: sample was checked to be a non-null object above; the value stays unknown.
    const claim: unknown = Object.hasOwn(sample, "memberships")
      ? (sample as Readonly<Record<string, unknown>>)["memberships"]
      : undefined;
    const { dropped } = readMemberships(claim);
    if (dropped.length > 0) {
      out.push({ sample: index, entries: dropped });
    }
  }
  return out;
}

export function pd039(input: {
  readonly cwd: string;
  readonly config: PermDockConfig;
  readonly manifest: SupabaseHookManifest;
}): readonly DoctorFinding[] {
  const findings: DoctorFinding[] = [];
  const missing = missingHelpersInFiles(
    input.cwd,
    input.config,
    input.manifest,
  );
  if (missing.length > 0) {
    findings.push({
      code: "PD039",
      severity: "warning",
      message: missingHelpersMessage(input.manifest, missing).slice(
        "PD039 ".length,
      ),
      fix: "run permdock generate --only rls, or set rls.out to the file that holds the helpers (with {part} for rls.split output) or write them next to the hook",
    });
  }
  const fixture = input.config.doctor?.claims;
  if (fixture !== undefined) {
    const parsed = readClaimsFixture(resolve(input.cwd, fixture));
    if (!parsed.ok) {
      findings.push({
        code: "PD039",
        severity: "warning",
        message: `doctor.claims ${fixture} is not a JSON file doctor can read (${parsed.message}), so the claim budget went unchecked`,
        fix: "point doctor.claims at a JSON array of sample claims",
      });
      return findings;
    }
    const samples = Array.isArray(parsed.value) ? parsed.value : [];
    for (const claim of oversizedClaims(samples, input.manifest)) {
      findings.push({
        code: "PD039",
        severity: "warning",
        message: `claim ${claim.name} is ${String(claim.bytes)} bytes of JSON in ${fixture}, more than the ${String(input.manifest.budget.bytes)}-byte memberships budget`,
        fix: "return less from the claim function, or read the data per request instead of from the token",
      });
    }
    for (const { sample, entries } of droppedMemberships(samples)) {
      findings.push({
        code: "PD039",
        severity: "warning",
        message: `sample ${String(sample)} in ${fixture} has memberships ${entries.map((entry) => `[${String(entry)}]`).join(", ")} that subjectFromSupabase drops (membership-dropped)`,
        fix: "emit { scope, id, roles } (or tenant, team or on) with a non-empty roles array for each entry",
      });
    }
  }
  return findings;
}

function readClaimsFixture(
  path: string,
):
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly message: string } {
  try {
    return { ok: true, value: JSON.parse(readFileSync(path, "utf8")) };
  } catch (error) {
    return {
      ok: false,
      message: error instanceof Error ? error.message : String(error),
    };
  }
}
