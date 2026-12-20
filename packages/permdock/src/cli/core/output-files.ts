import {
  existsSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
} from "node:fs";
import { basename, dirname, resolve } from "node:path";

import type { SqlDeclaration } from "../sql/declarative.ts";

import { dateAt } from "../../core/time.ts";
import { parseSqlDeclarations, renderDeclarative } from "../sql/declarative.ts";
import { stampHelpers } from "../sql/digest.ts";
import { applyFiles } from "./files.ts";
import { replayedSeeds, seedDeltaSql, seedRest } from "./seed-delta.ts";
import { shortDiff } from "./text-diff.ts";

/**
 * One generated file: `part` names it in drift reports, `rel` is relative to
 * the working directory, `-` for stdout.
 */
export type OutputFile = {
  readonly part: string;
  readonly rel: string;
  readonly text: string;
};

export const STDOUT = "-";

/** How `path` on disk differs from `expected`; `undefined` when `same` holds. */
export function fileDrift(
  path: string,
  expected: string,
  same: (onDisk: string, expected: string) => boolean = (a, b) => a === b,
):
  | { readonly kind: "missing" }
  | { readonly kind: "differs"; readonly onDisk: string }
  | undefined {
  if (!existsSync(path)) {
    return { kind: "missing" };
  }
  const onDisk = readFileSync(path, "utf8");
  return same(onDisk, expected) ? undefined : { kind: "differs", onDisk };
}

/**
 * `--check`: one entry per file that is missing or differs, naming its part; a
 * differing file carries a short diff.
 */
export function driftOf(cwd: string, files: readonly OutputFile[]): string[] {
  const drift: string[] = [];
  for (const file of files) {
    if (file.rel === STDOUT) {
      continue;
    }
    const found = fileDrift(resolve(cwd, file.rel), file.text);
    if (found?.kind === "missing") {
      drift.push(`${file.part}: missing ${file.rel}`);
    } else if (found?.kind === "differs") {
      drift.push(
        `${file.part}: ${file.rel}\n${shortDiff(file.rel, found.onDisk, file.text)}`,
      );
    }
  }
  return drift;
}

/**
 * Writes every file but the stdout ones, all or nothing, and returns the stdout
 * text for printing.
 */
export function writeOutputFiles(
  cwd: string,
  files: readonly OutputFile[],
): { readonly wrote: readonly string[]; readonly printed: string } {
  const onDisk = files.filter((file) => file.rel !== STDOUT);
  applyFiles(
    cwd,
    onDisk.map((file) => ({ path: file.rel, text: file.text })),
  );
  return {
    wrote: onDisk.map((file) => file.rel),
    printed: files
      .filter((file) => file.rel === STDOUT)
      .map((file) => file.text.trimEnd())
      .join("\n"),
  };
}

export const SPLIT_PARTS = [
  "helpers",
  "seeds",
  "indexes",
  "policies",
  "hook",
] as const;

export type SplitPart = (typeof SPLIT_PARTS)[number];

/**
 * `--split helpers,seeds,indexes,policies,hook`: the parts in that fixed order,
 * or an error.
 */
export function parseSplit(
  raw: string | undefined,
): readonly SplitPart[] | string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const names = raw
    .split(",")
    .map((name) => name.trim())
    .filter((name) => name !== "");
  const unknown = names.filter(
    (name) => !SPLIT_PARTS.some((part) => part === name),
  );
  if (unknown.length > 0 || names.length === 0) {
    return `rls.split takes helpers, seeds, indexes, policies and hook, got '${raw}'`;
  }
  return SPLIT_PARTS.filter((part) => names.includes(part));
}

/** Whether `rel` sits in the pg-delta schema directory, `{part}` paths included. */
export function underSchemaDir(rel: string, schemaDir: string): boolean {
  const root = schemaDir.replace(/\/$/u, "");
  return rel === root || rel.startsWith(`${root}/`);
}

/**
 * A Realtime or Storage policy file beside the schema directory. A scoped sync
 * loads only that directory, and its shadow database has neither
 * `realtime.messages` nor `storage.objects`.
 */
export function serviceRel(schemaDir: string, file: string): string {
  const root = schemaDir.replace(/\/$/u, "");
  const slash = root.lastIndexOf("/");
  const parent = slash === -1 ? "." : root.slice(0, slash);
  return `${parent}/service/${file}`;
}

/** The path of one split part: `{part}` in `out` replaced by the part name. */
export function partPath(out: string, part: SplitPart | "follows"): string {
  return out.replaceAll("{part}", part);
}

/**
 * `rls.out` as the files doctor reads: the file, or each part of a `{part}`
 * template.
 */
export function outFiles(out: string | undefined): readonly string[] {
  if (out === undefined) {
    return [];
  }
  return out.includes("{part}")
    ? [...SPLIT_PARTS, "follows" as const].map((part) => partPath(out, part))
    : [out];
}

export const HELPER_FAMILIES = [
  "core",
  "membership",
  "custom-roles",
  "rows",
  "approvals",
  "graph",
  "audit",
  "shims",
] as const;

export type HelperFamily = (typeof HELPER_FAMILIES)[number];

/**
 * pg-delta layout for declarative schema files:
 *
 * - `'single'`: one `helpers.sql` and one `policies/permdock.sql`.
 * - `'localized'`: helper families under `<schema>/helpers/<family>.sql` and
 *   per-table policy files under `<tableSchema>/policies/<table>.sql`.
 */
function splitTableSchema(
  table: string,
  defaultSchema = "public",
): { readonly schema: string; readonly table: string } {
  const cleaned = table.replaceAll('"', "").trim();
  const dot = cleaned.indexOf(".");
  if (dot === -1) {
    return { schema: defaultSchema, table: cleaned };
  }
  return { schema: cleaned.slice(0, dot), table: cleaned.slice(dot + 1) };
}

/**
 * Per-table policy file under the table's actual schema:
 * `<root>/<tableSchema>/policies/<table>.sql`.
 */
export function pgDeltaPolicyPath(
  root: string,
  table: string,
  defaultSchema = "public",
): string {
  const base = root.replace(/\/$/u, "");
  const parts = splitTableSchema(table, defaultSchema);
  return `${base}/${parts.schema}/policies/${parts.table}.sql`;
}

/**
 * One helper family file under the helper schema:
 * `<root>/<schema>/helpers/<family>.sql`.
 */
export function pgDeltaHelperFamilyPath(
  root: string,
  schema: string,
  family: HelperFamily,
): string {
  const base = root.replace(/\/$/u, "");
  return `${base}/${schema}/helpers/${family}.sql`;
}

/**
 * pg-delta's per-schema, unnumbered layout: pg-delta orders statements by their
 * dependencies, so no file needs a number to apply first. For `policies`, pass
 * the table's actual schema (or a `table` name) so non-`public` schemas are
 * never forced into `public`.
 */
export function pgDeltaPath(
  root: string,
  part: SplitPart,
  schema: string,
  options?: { readonly table?: string; readonly family?: HelperFamily },
): string {
  const base = root.replace(/\/$/u, "");
  switch (part) {
    case "helpers":
      return options?.family === undefined
        ? `${base}/${schema}/helpers.sql`
        : pgDeltaHelperFamilyPath(base, schema, options.family);
    case "indexes":
    case "seeds":
      return `${base}/${schema}/${part}.sql`;
    case "policies": {
      if (options?.table !== undefined) {
        return pgDeltaPolicyPath(base, options.table);
      }
      const policySchema = schema === "permdock" ? "public" : schema;
      return `${base}/${policySchema}/policies/permdock.sql`;
    }
    case "hook":
      return `${base}/${schema}/functions/custom_access_token_hook.sql`;
    default: {
      const exhaustive: never = part;
      return exhaustive;
    }
  }
}

function classifyHelperFamily(decl: SqlDeclaration): HelperFamily {
  const name = decl.id.name.toLowerCase();
  if (
    decl.id.kind === "schema" ||
    decl.id.kind === "extension" ||
    decl.id.kind === "type" ||
    name === "role_permissions" ||
    name === "permdock_policy_bundle" ||
    name === "permdock_user_id" ||
    name === "permdock_has" ||
    name === "permdock_has_for" ||
    name === "permdock_has_permission" ||
    name === "permdock_role_grant_keys" ||
    name === "permdock_permission_keys" ||
    name === "permdock_role_permissions" ||
    name === "permdock_trusted_role_permissions" ||
    name === "permdock_actor_may_write" ||
    name === "permdock_subject" ||
    name === "permdock_bootstrap_permissions"
  ) {
    return "core";
  }
  if (
    name.includes("custom_role") ||
    name === "permdock_ceiling" ||
    name === "permdock_custom_keys" ||
    name === "permdock_is_shared_role" ||
    name === "permdock_role_in"
  ) {
    return "custom-roles";
  }
  if (
    name.includes("approval") ||
    name.includes("approver") ||
    name.includes("_decides") ||
    name.includes("manages_row") ||
    name.includes("managed_row")
  ) {
    return "approvals";
  }
  if (name.includes("closure") || name.startsWith("permdock_restricted_")) {
    return "graph";
  }
  if (
    name.includes("read_audit") ||
    name.startsWith("permdock_read_") ||
    name.includes("break_glass")
  ) {
    return "audit";
  }
  if (
    name.includes("_rows") ||
    name.includes("_row_keys") ||
    name.includes("_match") ||
    name.startsWith("can_") ||
    name.includes("_visible") ||
    name.includes("_mask") ||
    name.includes("_lookup")
  ) {
    return "rows";
  }
  if (
    name.startsWith("member_") ||
    name.startsWith("permitted_") ||
    name.startsWith("managed_") ||
    name.includes("authz_version") ||
    name.includes("holders_") ||
    name.includes("transfer_only") ||
    name.includes("can_assign") ||
    name.includes("assignment_")
  ) {
    return "membership";
  }
  if (decl.comments.some((line) => line.toLowerCase().includes("shim"))) {
    return "shims";
  }
  return "core";
}

/**
 * Splits helper SQL into declarative family files under `<schema>/helpers/`,
 * preserving comments, grants and dependencies, and stamps each family file's
 * final bytes.
 */
export function splitHelperFamilies(
  sql: string,
): readonly { readonly family: HelperFamily; readonly text: string }[] {
  const doc = parseSqlDeclarations(sql);
  const buckets = new Map<HelperFamily, SqlDeclaration[]>();
  for (const decl of doc.declarations) {
    const family = classifyHelperFamily(decl);
    const list = buckets.get(family) ?? [];
    list.push(decl);
    buckets.set(family, list);
  }
  const result: { readonly family: HelperFamily; readonly text: string }[] = [];
  for (const family of HELPER_FAMILIES) {
    const items = buckets.get(family);
    if (items === undefined || items.length === 0) {
      continue;
    }
    const body = renderDeclarative({
      header: [`-- permdock helpers (${family})`],
      declarations: items,
      upgrades: [],
      externalExtensions: [],
    });
    result.push({ family, text: stampHelpers(body) });
  }
  return result;
}

export type LayoutConversionResult = {
  readonly ok: boolean;
  /** Legacy single-file paths on disk that would duplicate the localized files. */
  readonly conflicts: readonly string[];
  /** Legacy files removed when `apply: true`. */
  readonly removed: readonly string[];
  readonly error?: string;
};

/**
 * Checked conversion helper from the legacy single-file pg-delta layout
 * (`<schemaDir>/<schema>/helpers.sql`,
 * `<schemaDir>/public/policies/permdock.sql`) to the localized layout
 * (`<schema>/helpers/<family>.sql` and `<tableSchema>/policies/<table>.sql`).
 *
 * Refuses when legacy single-file producers remain on disk alongside localized
 * files so pg-delta never sees duplicate object definitions. With `apply:
 * true`, removes the legacy single files after verifying the planned
 * replacements.
 */
export function convertSingleFileLayout(input: {
  readonly cwd: string;
  readonly schemaDir: string;
  readonly schema: string;
  readonly plannedFiles: readonly OutputFile[];
  readonly apply?: boolean;
}): LayoutConversionResult {
  const root = input.schemaDir.replace(/\/$/u, "");
  const policySchema = input.schema === "permdock" ? "public" : input.schema;
  const legacyPolicyFile = `${root}/${policySchema}/policies/permdock.sql`;
  const plannedRels = new Set(input.plannedFiles.map((file) => file.rel));
  const hasLocalizedHelpers = input.plannedFiles.some((file) =>
    file.rel.startsWith(`${root}/${input.schema}/helpers/`),
  );
  const hasLocalizedPolicies = input.plannedFiles.some(
    (file) =>
      file.part.startsWith("policies") &&
      file.rel.includes("/policies/") &&
      file.rel !== legacyPolicyFile,
  );

  const legacyCandidates: string[] = [];
  if (hasLocalizedHelpers) {
    legacyCandidates.push(`${root}/${input.schema}/helpers.sql`);
  }
  if (hasLocalizedPolicies) {
    legacyCandidates.push(legacyPolicyFile);
  }

  const conflicts = legacyCandidates.filter(
    (rel) => !plannedRels.has(rel) && existsSync(resolve(input.cwd, rel)),
  );
  if (conflicts.length === 0) {
    return { ok: true, conflicts: [], removed: [] };
  }
  if (input.apply !== true) {
    return {
      ok: false,
      conflicts,
      removed: [],
      error: `duplicate SQL producers detected from the legacy single-file layout: ${conflicts.join(", ")}; remove them or run layout conversion with apply: true before writing localized files`,
    };
  }
  for (const rel of conflicts) {
    rmSync(resolve(input.cwd, rel), { force: true });
  }
  return { ok: true, conflicts: [], removed: conflicts };
}

/**
 * Whether `--seeds-out` names a migrations directory: it ends with \`/\` or is
 * an existing directory.
 */
export function isSeedsDirectory(cwd: string, out: string): boolean {
  if (out === STDOUT) {
    return false;
  }
  if (out.endsWith("/")) {
    return true;
  }
  const path = resolve(cwd, out);
  return existsSync(path) && statSync(path).isDirectory();
}

/**
 * A generated data migration at `out`: a file, `-` for stdout, or a migrations
 * directory that gets a new versioned file only when the newest one starting
 * with `marker` differs. With `check`, the planned file is always returned, so
 * drift names it. `reserved` lists the files this run already plans, so two
 * data migrations never share a version.
 */
export function dataMigrationFile(input: {
  readonly cwd: string;
  readonly out: string;
  readonly part: string;
  readonly marker: string;
  readonly text: string;
  readonly now: Date;
  readonly check: boolean;
  readonly reserved?: readonly string[];
}): OutputFile | undefined {
  if (!isSeedsDirectory(input.cwd, input.out)) {
    return { part: input.part, rel: input.out, text: input.text };
  }
  const planned = seedsMigration(
    input.cwd,
    input.out,
    input.marker,
    input.text,
    input.now,
    input.part,
    input.reserved,
  );
  return !planned.current || input.check
    ? { part: input.part, rel: planned.rel, text: input.text }
    : undefined;
}

export type SeedDelta = {
  readonly added: number;
  readonly removed: number;
  /** The migration the rows are compared with. */
  readonly since?: string;
};

/** A seed row is one ` ('role', …)` line of the values list. */
function seedRows(text: string): ReadonlySet<string> {
  return new Set(
    text
      .split("\n")
      .filter((line) => line.startsWith("  ("))
      .map((line) => line.replace(/,$/u, "")),
  );
}

/** The seed rows `next` adds to and removes from `previous`. */
export function seedDelta(previous: string, next: string): SeedDelta {
  const before = seedRows(previous);
  const after = seedRows(next);
  return {
    added: [...after].filter((row) => !before.has(row)).length,
    removed: [...before].filter((row) => !after.has(row)).length,
  };
}

function plural(count: number): string {
  return count === 1 ? "row" : "rows";
}

/** `seeds: +2 rows, -1 row since <file>` for a new seeds migration. */
export function seedDeltaNote(delta: SeedDelta): string {
  return `seeds: +${String(delta.added)} ${plural(delta.added)}, -${String(delta.removed)} ${plural(delta.removed)} against the newest seeds migration (${delta.since ?? "none"})`;
}

/** `YYYYMMDDHHMMSS` in UTC, the Supabase migration version. */
export function migrationVersion(now: Date): string {
  return now
    .toISOString()
    .replaceAll(/[^0-9]/gu, "")
    .slice(0, 14);
}

const VERSION_PREFIX = /^\d{14}(?=_)/u;

/**
 * The version of a new migration that sorts after every migration in `names`:
 * one second past the newest, so the same directory always gives the same name.
 * Only a directory with no versioned migration falls back to `now`.
 */
export function nextMigrationVersion(
  names: readonly string[],
  now: Date,
): string {
  const times = names.flatMap((name) => {
    const stamp = VERSION_PREFIX.exec(name)?.[0];
    return stamp === undefined
      ? []
      : [
          Date.UTC(
            Number(stamp.slice(0, 4)),
            Number(stamp.slice(4, 6)) - 1,
            Number(stamp.slice(6, 8)),
            Number(stamp.slice(8, 10)),
            Number(stamp.slice(10, 12)),
            Number(stamp.slice(12, 14)),
          ),
        ];
  });
  return migrationVersion(
    dateAt({
      epochMilliseconds: Math.max(
        now.getTime(),
        ...times.map((time) => time + 1000),
      ),
    }),
  );
}

/**
 * The seeds part in a migrations directory: the newest migration there that
 * starts with \`marker\` when its text is \`text\` already, otherwise a new
 * \`<version>_permdock_seeds.sql\` one second after the newest migration
 * (\`nextMigrationVersion\`), so a regeneration of the same directory names it
 * the same. \`current\` is false when a new one is due. \`label\` replaces
 * \`seeds\` in the file name for the other generated data migrations.
 * \`reserved\` holds paths, relative to \`cwd\`, that this run writes; the ones
 * in \`dir\` count as migrations already there.
 */
export function seedsMigration(
  cwd: string,
  dir: string,
  marker: string,
  text: string,
  now: Date,
  label = "seeds",
  reserved: readonly string[] = [],
  options: { readonly delta?: boolean } = {},
): {
  readonly rel: string;
  readonly current: boolean;
  /** What the file at `rel` holds: `text`, or only the changed rows. */
  readonly text: string;
  /**
   * Rows added and removed against the newest migration with `marker`, when
   * there is one.
   */
  readonly delta?: SeedDelta;
} {
  const base = dir.endsWith("/") ? dir.slice(0, -1) : dir;
  const path = resolve(cwd, base);
  const marked = existsSync(path)
    ? readdirSync(path)
        .filter((name) => name.endsWith(".sql"))
        .toSorted()
        .flatMap((name) => {
          const contents = readFileSync(resolve(path, name), "utf8");
          return contents.startsWith(marker) ? [{ name, contents }] : [];
        })
    : [];
  const latest = marked.at(-1);
  if (latest?.contents === text) {
    return { rel: `${base}/${latest.name}`, current: true, text };
  }
  const names = [
    ...(existsSync(path) ? readdirSync(path) : []),
    ...reserved
      .filter((rel) => resolve(cwd, dirname(rel)) === path)
      .map((rel) => basename(rel)),
  ];
  const rel = `${base}/${nextMigrationVersion(names, now)}_permdock_${label}.sql`;
  if (latest === undefined) {
    return { rel, current: false, text };
  }
  const applied =
    options.delta === true
      ? replayedSeeds(marked.map((item) => item.contents))
      : undefined;
  const changed =
    applied === undefined
      ? undefined
      : seedDeltaSql(applied, text, latest.name);
  if (changed === undefined) {
    return {
      rel,
      current: false,
      text,
      delta: { ...seedDelta(latest.contents, text), since: latest.name },
    };
  }
  if (changed.same && seedRest(latest.contents) === seedRest(text)) {
    return {
      rel: `${base}/${latest.name}`,
      current: true,
      text: latest.contents,
    };
  }
  return {
    rel,
    current: false,
    text: changed.text,
    delta: {
      added: changed.added,
      removed: changed.removed,
      since: latest.name,
    },
  };
}
