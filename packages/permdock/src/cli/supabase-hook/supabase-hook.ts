import { existsSync, readFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";

import type { Policy } from "../../core/policy-types.ts";
import type { Scope } from "../../core/scopes.ts";
import type {
  SupabaseDatabaseManifest,
  SupabaseHookManifest,
} from "../../supabase/manifest.ts";
import type { OutputFile } from "../core/output-files.ts";
import type { CommandResult } from "../core/result.ts";
import type { StagedFiles } from "../generate/plugin.ts";
import type { CliIo, PermDockConfig, SupabaseSchemas } from "../types.ts";
import type { SupabaseHookManifestDraft } from "./manifest.ts";
import type { HookOverrides } from "./sql.ts";

import { isRecord } from "../../core/compact.ts";
import { scopeList } from "../../core/scopes.ts";
import { PERMDOCK_SCHEMA } from "../../supabase/sources.ts";
import {
  driftOf,
  partPath,
  pgDeltaPath,
  serviceRel,
  STDOUT,
  underSchemaDir,
  writeOutputFiles,
} from "../core/output-files.ts";
import { readJsonFile, writeFileEnsuringDir } from "../files.ts";
import { readTextWithStaged } from "../generate/staged.ts";
import { formatManifestJson, MANIFEST_FILE } from "../manifest-json.ts";
import { requirePolicy } from "../project/load.ts";
import { tryKeyReasons } from "../rls/key-reasons.ts";
import { withProviderEntries } from "../rls/provider-entries.ts";
import { hookUri } from "../rls/rbac.ts";
import { withTableReads } from "../rls/table-reads.ts";
import { declarativeSql } from "../sql/declarative.ts";
import { HOOK_MARKER, hookMarkerFields } from "../sql/markers.ts";
import { withSchemaDefaults } from "../sql/schema-tables.ts";
import { supabaseConfig } from "../supabase-config.ts";
import { supabaseDir } from "../supabase-dir.ts";
import {
  isSupabaseSchemas,
  resolveSchemas,
  schemasRefusal,
} from "../supabase-schemas.ts";
import {
  missingHelpersInDb,
  missingHelpersInFiles,
  missingHelpersMessage,
} from "../supabase-setup.ts";
import {
  grantsLabel,
  hooklessDatabase,
  supabaseDatabaseManifest,
  supabaseHookManifest,
  supabaseHookSql,
} from "./emit/hook-sql.ts";
import { defaultOut, hookMarker } from "./manifest.ts";
import { configBlock } from "./sql.ts";
import { asideAuthzReceive, keepsAuthzReceive } from "./version.ts";

export { supabaseHookManifest, supabaseHookSql };

const SUPABASE_HELP = `permdock supabase inspect [--json] [--out [permdock.manifest.json]] [--check]

The token hook is written by \`permdock generate\` (from the supabaseHook() or supabase() plugin or
rls.split), which reads supabase.hook from
permdock.config.ts: the tableMembershipSource / junctionMembershipSource sources the app passes as
memberships. It emits custom_access_token_hook(jsonb), the grants it needs, the permdock_authz_version
table and its triggers. Under pg-delta (the default) the file goes to
supabase/schemas/<schema>/functions/custom_access_token_hook.sql and the grants stay in it; under
--schemas migra, --grants-out takes the privileges supabase db diff drops. Nothing is granted to
service_role unless supabase.hook.api is set, which grants its wrappers to it.

inspect prints the manifest: helper schema, names and signatures, tenant claim, budget, the claims
the hook writes, the membership sources and the columns that decide them. --out writes it as JSON,
to permdock.manifest.json without a path; --check exits 1 when that file differs.
`;

/**
 * The hook part of `rls.split`: `rls.out` with `{part}` replaced by `hook`,
 * when `rls.split` lists `hook`, or, without `rls.split`, when that file
 * carries the hook marker.
 */
function splitHookOut(
  cwd: string,
  config: PermDockConfig,
  staged?: StagedFiles,
): string | undefined {
  const out = config.rls?.out;
  if (out?.includes("{part}") !== true) {
    return undefined;
  }
  const rel = partPath(out, "hook");
  const split = config.rls?.split;
  if (split !== undefined) {
    return split.includes("hook") ? rel : undefined;
  }
  const text = readTextWithStaged(cwd, rel, staged);
  return text?.includes(HOOK_MARKER) === true ? rel : undefined;
}

/**
 * `supabase.hook.out`, else the hook part of `rls.split`, else pg-delta's
 * per-schema path under pg-delta, else `supabase/permdock-hook.sql`.
 */
export function hookOut(
  cwd: string,
  config: PermDockConfig,
  schema?: string,
  flag?: SupabaseSchemas,
  staged?: StagedFiles,
): string {
  const split =
    config.supabase?.hook?.out === undefined
      ? splitHookOut(cwd, config, staged)
      : undefined;
  if (split !== undefined) {
    return split;
  }
  const schemas = resolveSchemas(cwd, config, flag);
  return config.supabase?.hook?.out !== undefined || schemas.mode !== "pg-delta"
    ? defaultOut(config)
    : pgDeltaPath(
        schemas.schemaDir,
        "hook",
        schema ??
          config.supabase?.hook?.schema ??
          config.rls?.schema ??
          PERMDOCK_SCHEMA,
      );
}

function markerDrift(
  onDisk: string,
  expected: SupabaseHookManifestDraft,
  outRel: string,
): string {
  const found = hookMarkerFields(onDisk);
  if (found === undefined) {
    return `supabase hook drift: ${outRel} has no ${HOOK_MARKER} line`;
  }
  const want = hookMarkerFields(hookMarker(expected)) ?? {};
  const changed = Object.keys(want)
    .filter((key) => found[key] !== want[key])
    .map((key) => `${key} ${found[key] ?? "(none)"} -> ${want[key] ?? ""}`);
  return changed.length === 0
    ? "supabase hook drift"
    : `supabase hook drift: ${changed.join("; ")}`;
}

type ManagementApi = NonNullable<SupabaseHookManifest["managementApi"]>;

/** Supabase's default access token lifetime when `[auth] jwt_expiry` is unset. */
const DEFAULT_JWT_EXPIRY = 3600;

function managementApi(
  cwd: string,
  manifest: SupabaseHookManifest,
): ManagementApi {
  return {
    hook_custom_access_token_enabled: true,
    hook_custom_access_token_uri: hookUri(manifest.hook.schema),
    jwt_exp: supabaseConfig(cwd).jwtExpiry ?? DEFAULT_JWT_EXPIRY,
  };
}

function inspectText(
  manifest: SupabaseHookManifest,
  api: ManagementApi,
): string {
  return [
    `hook ${manifest.hook.schema}.${manifest.hook.function} (${manifest.hook.out})`,
    `helpers ${manifest.helpers.functions.map((fn) => `${manifest.helpers.schema}.${fn}`).join(", ")}`,
    `tenant claim ${manifest.tenantClaim}`,
    `budget ${String(manifest.budget.bytes)} bytes of ${manifest.budget.measure}`,
    `claims ${manifest.claims.map((claim) => `${claim.name}${claim.source === "permdock" ? "" : ` (${claim.source})`}${claim.budget ? " [budget]" : ""}`).join(", ")}`,
    `authz_ver ${manifest.authzVersion ? "on" : "off"}`,
    ...fixtureRolesLine(manifest),
    `hook_custom_access_token_enabled ${String(api.hook_custom_access_token_enabled)}`,
    `hook_custom_access_token_uri ${api.hook_custom_access_token_uri}`,
    `jwt_exp ${String(api.jwt_exp)}`,
  ].join("\n");
}

function databaseInspectText(manifest: SupabaseDatabaseManifest): string {
  return [
    "no token hook (rls.authorize: database, no supabase.hook)",
    `helpers ${manifest.helpers.functions.map((fn) => `${manifest.helpers.schema}.${fn}`).join(", ")}`,
    `tenant claim ${manifest.tenantClaim}`,
    ...fixtureRolesLine(manifest),
  ].join("\n");
}

/**
 * The roles better-supabase's access matrix signs in as, when the manifest
 * names them.
 */
function fixtureRolesLine(
  manifest: SupabaseDatabaseManifest | SupabaseHookManifest,
): readonly string[] {
  const roles = manifest.fixtureRoles;
  return roles === undefined || roles.length === 0
    ? []
    : [`fixture roles ${roles.join(", ")}`];
}

/**
 * Writes the manifest to `rel`, or with `check` compares it as JSON, so a
 * formatter that reflows the file is not drift.
 */
/**
 * Adds `project.dir`, the config's folder relative to the directory that holds
 * `supabase/`, when the two differ.
 */
function withProject<T extends SupabaseDatabaseManifest | SupabaseHookManifest>(
  cwd: string,
  manifest: T,
): T {
  const root = dirname(resolve(cwd, supabaseDir(cwd)));
  const dir = relative(root, resolve(cwd)).replaceAll("\\", "/");
  if (dir === "" || dir.startsWith("..")) return manifest;
  return { ...manifest, project: { dir } };
}

/** A file `runSupabase` hands to `permdock generate` instead of writing it. */
export type SupabaseEmittedFile = {
  readonly path: string;
  readonly contents: string;
};

export type SupabaseOutcome = CommandResult & {
  /** With `emit`, the files to write; nothing is written. */
  readonly files?: readonly SupabaseEmittedFile[];
};

function manifestFile(
  cwd: string,
  rel: string,
  manifest: SupabaseDatabaseManifest | SupabaseHookManifest,
  check: boolean,
  emit = false,
): SupabaseOutcome {
  const path = resolve(cwd, rel);
  if (emit) {
    return {
      code: 0,
      output: "",
      files: [{ path: rel, contents: formatManifestJson(manifest) }],
    };
  }
  if (!check) {
    writeFileEnsuringDir(path, formatManifestJson(manifest));
    return { code: 0, output: `wrote ${rel}` };
  }
  if (!existsSync(path)) {
    return { code: 1, output: `supabase manifest drift: missing ${rel}` };
  }
  let onDisk: unknown;
  try {
    onDisk = readJsonFile(path);
  } catch {
    return { code: 1, output: `supabase manifest drift: ${rel} is not JSON` };
  }
  const found: Record<string, unknown> = isRecord(onDisk)
    ? Object.fromEntries(Object.entries(onDisk))
    : {};
  const changed = [
    ...new Set([...Object.keys(manifest), ...Object.keys(found)]),
  ].filter(
    (key) =>
      JSON.stringify(Reflect.get(manifest, key)) !== JSON.stringify(found[key]),
  );
  return changed.length === 0
    ? { code: 0, output: "supabase manifest up to date" }
    : {
        code: 1,
        output: `supabase manifest drift: ${rel} differs in ${changed.join(", ")}; run permdock supabase inspect --out ${rel}`,
      };
}

export async function loadScopes(
  cwd: string,
  config: PermDockConfig,
): Promise<readonly Scope[]> {
  return scopeList((await loadHookPolicy(cwd, config)).scopes);
}

function loadHookPolicy(cwd: string, config: PermDockConfig): Promise<Policy> {
  return requirePolicy(
    cwd,
    config.policy,
    "the supabaseHook plugin needs policy in permdock.config.ts",
  );
}

export async function runSupabase(input: {
  readonly cwd: string;
  readonly config: PermDockConfig;
  readonly rest: readonly string[];
  /** `true` for a bare `--out`. */
  readonly out?: string | true;
  readonly check: boolean;
  readonly json?: boolean;
  readonly db?: string;
  readonly activeFrom?: string;
  readonly budget?: string;
  readonly schema?: string;
  readonly grantsOut?: string;
  /** `--schemas`: `pg-delta`, `migra` or `migrations`. */
  readonly schemas?: string;
  /**
   * Return the files in `files` and write nothing, for `permdock generate`,
   * whose pipeline writes, compares them for `--check` or plans them for
   * `--dry-run`.
   */
  readonly emit?: boolean;
  /** In-memory files staged by upstream tasks in the current generate run. */
  readonly staged?: StagedFiles;
  readonly io: CliIo;
}): Promise<SupabaseOutcome> {
  const [area, action] = input.rest;
  const badSchemas = schemasRefusal("supabase", input.schemas);
  if (badSchemas !== undefined) {
    return { code: 2, output: badSchemas };
  }
  const flag = isSupabaseSchemas(input.schemas) ? input.schemas : undefined;
  const schemas = resolveSchemas(input.cwd, input.config, flag);
  const overrides: HookOverrides = Object.fromEntries(
    Object.entries({
      activeFrom: input.activeFrom,
      budget: input.budget,
      schema: input.schema,
    }).filter(([, value]) => value !== undefined),
  );
  if (area === "inspect" && action === undefined) {
    const policy = await loadHookPolicy(input.cwd, input.config);
    const config = await withSchemaDefaults(input.cwd, input.config, policy);
    const reasons = tryKeyReasons(input.config, policy, input.cwd);
    if (hooklessDatabase(input.config)) {
      const bare = withProject(
        input.cwd,
        withProviderEntries(
          input.cwd,
          config,
          policy,
          await withTableReads(
            input.cwd,
            input.config,
            supabaseDatabaseManifest(
              scopeList(policy.scopes),
              config,
              overrides,
              policy,
            ),
            reasons,
            input.staged,
          ),
        ),
      );
      if (input.out !== undefined || input.check || input.emit === true) {
        return manifestFile(
          input.cwd,
          typeof input.out === "string" ? input.out : MANIFEST_FILE,
          bare,
          input.check,
          input.emit,
        );
      }
      return {
        code: 0,
        output:
          input.json === true
            ? JSON.stringify(bare, null, 2)
            : databaseInspectText(bare),
      };
    }
    const manifest = withProject(
      input.cwd,
      withProviderEntries(
        input.cwd,
        config,
        policy,
        await withTableReads(
          input.cwd,
          input.config,
          supabaseHookManifest(
            scopeList(policy.scopes),
            config,
            {
              ...overrides,
              out: hookOut(
                input.cwd,
                input.config,
                input.schema,
                flag,
                input.staged,
              ),
              schemas: schemas.mode,
            },
            policy,
          ),
          reasons,
          input.staged,
        ),
      ),
    );
    const api = managementApi(input.cwd, manifest);
    if (input.out !== undefined || input.check || input.emit === true) {
      return manifestFile(
        input.cwd,
        typeof input.out === "string" ? input.out : MANIFEST_FILE,
        { ...manifest, managementApi: api },
        input.check,
        input.emit,
      );
    }
    return {
      code: 0,
      output:
        input.json === true
          ? JSON.stringify(
              {
                ...manifest,
                managementApi: managementApi(input.cwd, manifest),
              },
              null,
              2,
            )
          : inspectText(manifest, api),
    };
  }
  if (area !== "hook" || action !== "generate") {
    return { code: 2, output: SUPABASE_HELP };
  }
  if (input.grantsOut !== undefined && schemas.mode !== "migra") {
    return {
      code: 2,
      output: `supabaseHook({ grantsOut }) is for schemas: 'migra': ${schemas.mode === "pg-delta" ? "pg-delta keeps the grants in the hook file" : "a hand-written migration keeps its grants"}, so drop --grants-out`,
    };
  }
  const scopes = await loadScopes(input.cwd, input.config);
  const generated = supabaseHookSql(
    scopes,
    input.config,
    overrides,
    grantsLabel(input.grantsOut),
    input.cwd,
  );
  const { grants, manifest } = generated;
  const outRel =
    typeof input.out === "string"
      ? input.out
      : hookOut(input.cwd, input.config, input.schema, flag);
  // A hook file under the schema directory is declarative, including hook.out.
  const declarative =
    schemas.mode === "pg-delta" && underSchemaDir(outRel, schemas.schemaDir);
  const aside = declarative
    ? asideAuthzReceive(generated.sql, keepsAuthzReceive(input.config))
    : { sql: generated.sql, receive: undefined };
  const sql = declarative ? declarativeSql(aside.sql) : aside.sql;
  const receiveFile: readonly OutputFile[] =
    aside.receive === undefined || schemas.mode !== "pg-delta"
      ? []
      : [
          {
            part: "realtime",
            rel: serviceRel(schemas.schemaDir, "realtime/authz.sql"),
            text: aside.receive,
          },
        ];
  const outPath = resolve(input.cwd, outRel);
  const hook = input.config.supabase?.hook;
  const grantsFile: readonly OutputFile[] =
    input.grantsOut === undefined
      ? []
      : [{ part: "grants", rel: input.grantsOut, text: grants }];
  const block = configBlock(
    input.cwd,
    input.schema ?? hook?.schema ?? input.config.rls?.schema ?? PERMDOCK_SCHEMA,
    hook?.jwtExpiry ?? 900,
  );
  if (input.check) {
    if (!existsSync(outPath)) {
      return { code: 1, output: `supabase hook drift: missing ${outRel}` };
    }
    const onDisk = readFileSync(outPath, "utf8");
    if (onDisk !== sql) {
      return { code: 1, output: markerDrift(onDisk, manifest, outRel) };
    }
    const drift = driftOf(input.cwd, [...receiveFile, ...grantsFile]);
    return drift.length === 0
      ? { code: 0, output: "supabase hook up to date" }
      : { code: 1, output: `supabase hook drift: ${drift.join("; ")}` };
  }
  const placed = { ...manifest, hook: { ...manifest.hook, out: outRel } };
  if (input.emit === true) {
    const extra = [...receiveFile, ...grantsFile];
    const missing =
      input.db === undefined
        ? missingHelpersInFiles(input.cwd, input.config, placed, input.staged)
        : await missingHelpersInDb(input.db, placed);
    return {
      code: 0,
      output: [
        ...extra
          .filter((file) => file.rel === STDOUT)
          .map((file) => file.text.trimEnd()),
        `add to ${block.file}:`,
        block.text,
        ...(missing.length === 0
          ? []
          : [missingHelpersMessage(placed, missing)]),
      ].join("\n"),
      files: [
        { path: outRel, contents: sql },
        ...extra
          .filter((file) => file.rel !== STDOUT)
          .map((file) => ({ path: file.rel, contents: file.text })),
      ],
    };
  }
  writeFileEnsuringDir(outPath, sql);
  const grantsWritten = writeOutputFiles(input.cwd, [
    ...receiveFile,
    ...grantsFile,
  ]);
  const missing =
    input.db === undefined
      ? missingHelpersInFiles(input.cwd, input.config, placed)
      : await missingHelpersInDb(input.db, placed);
  return {
    code: 0,
    output: [
      `wrote ${[outRel, ...grantsWritten.wrote].join(", ")}`,
      ...(grantsWritten.printed === "" ? [] : [grantsWritten.printed]),
      `add to ${block.file}:`,
      block.text,
      ...(missing.length === 0 ? [] : [missingHelpersMessage(placed, missing)]),
    ].join("\n"),
  };
}
