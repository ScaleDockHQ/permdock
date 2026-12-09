import { createRequire } from "node:module";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";

import type { BetterSupabaseActiveTenant } from "../../better-supabase/active-tenant.ts";
import type {
  DoctorFinding,
  DoctorInput,
  DoctorSource,
} from "../shared/doctor-types.ts";

import { activeTenantMismatch } from "../../better-supabase/active-tenant.ts";
import { authorizationProvider } from "../../better-supabase/provider.ts";
import { parseCatalog } from "../../catalog/parse.ts";
import { isRecord } from "../../core/compact.ts";
import { rootScope, scopeList } from "../../core/scopes.ts";
import { AUTHZ_TOPIC } from "../../supabase/authz-topic.ts";
import { catalogPath } from "../catalog-path.ts";
import { rel } from "../files.ts";
import {
  BETTER_SUPABASE_AUTHZ_TOPIC,
  betterSupabaseAuthzVersions,
  betterSupabaseConfig,
  betterSupabaseDefaults,
  betterSupabaseInstalled,
  betterSupabaseTenantClaim,
} from "../project/better-supabase.ts";
import { filesOf } from "../shared/doctor-files.ts";
import { withSchemaDefaults } from "../sql/schema-tables.ts";
import {
  hooklessDatabase,
  supabaseDatabaseManifest,
  supabaseHookManifest,
} from "../supabase-hook/emit/hook-sql.ts";
import { activeSource } from "../supabase-hook/memberships.ts";
import {
  BLOCK_KEYS_FROM_PROVIDER,
  SUBJECT_REGISTRY_BLOCKS,
  SUBJECT_REGISTRY_KEYS_FROM_PROVIDER,
  atLeast,
  installedBetterSupabase,
} from "./better-supabase-version.ts";
import { policyOf } from "./inputs.ts";

function lookupOf(
  input: DoctorInput,
): Parameters<typeof betterSupabaseConfig>[0] {
  return {
    cwd: input.cwd,
    ...(input.files === undefined ? {} : { files: input.files }),
    ...(input.config.betterSupabase?.config === undefined
      ? {}
      : { path: input.config.betterSupabase.config }),
  };
}

function activeTenantOf(
  config: Record<string, unknown>,
): BetterSupabaseActiveTenant | undefined {
  const blocks = config["blocks"];
  const permissions = isRecord(blocks) ? blocks["permissions"] : undefined;
  const value = isRecord(permissions) ? permissions["activeTenant"] : undefined;
  if (value === "claim" || value === "resolver") {
    return value;
  }
  if (isRecord(value) && typeof value["profileColumn"] === "string") {
    const key = value["key"];
    return {
      profileColumn: value["profileColumn"],
      ...(typeof key === "string" ? { key } : {}),
    };
  }
  return undefined;
}

/**
 * PermDock's token hook reads the active tenant from another place than
 * better-supabase's `blocks.permissions.activeTenant` writes it, so
 * `switch_organization` never changes the tenant claim.
 */
export async function pd078(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const hook = input.config.supabase?.hook;
  if (hook === undefined || hook.activeTenant === "request") {
    return [];
  }
  const config = await betterSupabaseConfig(lookupOf(input));
  if (config === undefined) {
    return [];
  }
  const activeTenant = activeTenantOf(config);
  if (activeTenant === undefined) {
    return [];
  }
  const policy = await policyOf(input);
  const root =
    policy === undefined ? undefined : rootScope(scopeList(policy.scopes));
  let from: ReturnType<typeof activeSource>;
  try {
    from = activeSource(
      betterSupabaseDefaults(input.config, config).supabase?.hook?.activeFrom,
      root ?? "tenant",
    );
  } catch {
    return [];
  }
  const mismatch = activeTenantMismatch(
    from,
    betterSupabaseTenantClaim(input.config, config),
    activeTenant,
  );
  return mismatch === undefined
    ? []
    : [
        {
          code: "PD078",
          severity: "warning",
          message: mismatch,
          fix: 'set supabase.hook.activeFrom, then run permdock generate; or, when the request resolves the tenant, set supabase.hook.activeTenant: "request"',
        },
      ];
}

type BlockPermissionKey = {
  readonly module: string;
  readonly action: string;
  readonly key: string;
};

function isBlockPermissionKey(value: unknown): value is BlockPermissionKey {
  return (
    isRecord(value) &&
    typeof value["module"] === "string" &&
    typeof value["action"] === "string" &&
    typeof value["key"] === "string"
  );
}

type BlockPermissionKeys =
  | { readonly kind: "keys"; readonly keys: readonly BlockPermissionKey[] }
  | { readonly kind: "former"; readonly path: string; readonly renamed: string }
  | { readonly kind: "unavailable" };

/**
 * better-supabase's `FormerPermissionKeyError`, matched by its stable `code`
 * because the project's copy of the class is not PermDock's import.
 */
function formerPermissionKey(
  error: unknown,
): { readonly path: string; readonly renamed: string } | undefined {
  if (
    isRecord(error) &&
    error["code"] === "former_permission_key" &&
    typeof error["path"] === "string" &&
    typeof error["renamed"] === "string"
  ) {
    return { path: error["path"], renamed: error["renamed"] };
  }
  return undefined;
}

/**
 * Every permission key the configured blocks check, from the project's own
 * `better-supabase/sql`. `former` is a `blocks.<name>.permissions` key that
 * better-supabase renamed and refuses; `unavailable` is a `better-supabase/sql`
 * that does not resolve, lacks `modulePermissionKeys` or refuses the config for
 * another reason.
 */
async function blockPermissionKeys(
  cwd: string,
  blocks: Record<string, unknown>,
): Promise<BlockPermissionKeys> {
  try {
    const file = createRequire(resolve(cwd, "package.json")).resolve(
      "better-supabase/sql",
    );
    // Optional peer: only a project with a better-supabase config reaches it.
    const sql: Record<string, unknown> = await import(pathToFileURL(file).href);
    const list = sql["modulePermissionKeys"];
    if (!isKeyLister(list)) {
      return { kind: "unavailable" };
    }
    const keys: unknown = list(blocks, Object.keys(blocks));
    return Array.isArray(keys)
      ? { kind: "keys", keys: keys.filter(isBlockPermissionKey) }
      : { kind: "unavailable" };
  } catch (error) {
    const former = formerPermissionKey(error);
    return former === undefined
      ? { kind: "unavailable" }
      : { kind: "former", ...former };
  }
}

function isKeyLister(
  value: unknown,
): value is (blocks: unknown, names: readonly string[]) => unknown {
  return typeof value === "function";
}

/**
 * A permission key a configured better-supabase block checks that the catalog
 * does not list: no role holds it, so the block's SQL checks deny it. The check
 * cannot run without `modulePermissionKeys` from the project's
 * `better-supabase/sql`, and then it is an error: a key that goes unchecked is
 * a block that denies. A block action key better-supabase renamed (`view`,
 * `edit`, `admin` and the rest) is its own error, because better-supabase
 * refuses the config before it lists a key.
 */
export async function pd079(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const config = await betterSupabaseConfig(lookupOf(input));
  const blocks = config?.["blocks"];
  if (!isRecord(blocks)) {
    return [];
  }
  const result = await blockPermissionKeys(input.cwd, blocks);
  switch (result.kind) {
    case "keys": {
      return missingBlockKeys(input, result.keys);
    }
    case "former": {
      return [
        {
          code: "PD079",
          severity: "error",
          message: `${result.path} is a former block action key: better-supabase renamed it to ${result.renamed} and refuses the config`,
          fix: "run better-supabase codemod naming, or rename the key by hand",
        },
      ];
    }
    case "unavailable": {
      return [
        {
          code: "PD079",
          severity: "error",
          message:
            "better-supabase/sql does not export modulePermissionKeys, so PermDock cannot list the permission keys the configured blocks check",
          fix: "install a better-supabase release that exports modulePermissionKeys from better-supabase/sql",
        },
      ];
    }
    default: {
      const unexpected: never = result;
      return unexpected;
    }
  }
}

function missingBlockKeys(
  input: DoctorInput,
  keys: readonly BlockPermissionKey[],
): readonly DoctorFinding[] {
  const files = filesOf(input);
  const path = catalogPath(input.config, input.cwd);
  if (!files.exists(path)) {
    return [];
  }
  let declared: ReadonlySet<string>;
  try {
    declared = new Set(
      parseCatalog(files.read(path)).permissions.map(({ key }) => key),
    );
  } catch {
    return [];
  }
  const missing = new Map<string, string[]>();
  for (const entry of keys) {
    if (!declared.has(entry.key)) {
      const uses = missing.get(entry.key) ?? [];
      uses.push(`blocks.${entry.module}.permissions.${entry.action}`);
      missing.set(entry.key, uses);
    }
  }
  const catalog = rel(input.cwd, path);
  return [...missing].map(([key, uses]): DoctorFinding => ({
    code: "PD079",
    severity: "error",
    message: `${key} (${[...new Set(uses)].join(", ")}) is not in ${catalog}, so no role holds it and better-supabase's SQL check denies it`,
    fix: `declare ${key} in the policy and run permdock collect, or map the block action to a key the catalog lists; defineBlocksConfig<typeof policy>() from permdock/better-supabase checks the keys at compile time`,
  }));
}

/**
 * PermDock's hook keeps `permdock_authz_version` and better-supabase's
 * `sessions.authzVersions` keeps `user_authz_versions`: two tables bump on
 * different triggers, and only one reaches the `authz_ver` claim.
 */
export async function pd082(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const hook = input.config.supabase?.hook;
  if (
    hook === undefined ||
    hook.version === false ||
    input.config.betterSupabase?.enabled === false
  ) {
    return [];
  }
  const config = await betterSupabaseConfig(lookupOf(input));
  if (config === undefined || !betterSupabaseAuthzVersions(config)) {
    return [];
  }
  return [
    {
      code: "PD082",
      severity: "warning",
      message:
        "supabase.hook keeps permdock_authz_version and better-supabase's blocks.sessions.authzVersions keeps user_authz_versions: two version tables bump on different triggers, and only PermDock's reaches the authz_ver claim",
      fix: "turn blocks.sessions.authzVersions off; PermDock's trigger broadcasts on better_supabase:authz and authz:<uid>, which better-supabase's subscribeAuthzVersions and SessionProvider read",
    },
  ];
}

/**
 * The hook broadcasts a version bump on another topic than better-supabase
 * subscribes to, or better-supabase is a dependency while its config is not
 * found, so the hook cannot read its tenant claim and sessions block.
 */
export async function pd087(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const hook = input.config.supabase?.hook;
  if (
    hook === undefined ||
    hook.version === false ||
    input.config.betterSupabase?.enabled === false
  ) {
    return [];
  }
  const config = await betterSupabaseConfig(lookupOf(input));
  const installed = config !== undefined || betterSupabaseInstalled(input);
  if (!installed) {
    return [];
  }
  const findings: DoctorFinding[] = [];
  const resolved = betterSupabaseDefaults(input.config, config, installed)
    .supabase?.hook?.broadcast;
  if (resolved !== false) {
    const topic = resolved?.topic ?? AUTHZ_TOPIC;
    if (topic !== BETTER_SUPABASE_AUTHZ_TOPIC) {
      findings.push({
        code: "PD087",
        severity: "error",
        message: `supabase.hook broadcasts authorization version changes on ${topic}, and better-supabase's subscribeAuthzVersions and SessionProvider listen on ${BETTER_SUPABASE_AUTHZ_TOPIC}: a role change never reaches a signed-in client`,
        fix: `remove supabase.hook.broadcast.topic, or set it to ${BETTER_SUPABASE_AUTHZ_TOPIC}, then run permdock generate`,
      });
    }
  }
  if (config === undefined) {
    findings.push({
      code: "PD087",
      severity: "warning",
      message:
        "better-supabase is a dependency but its config file was not found from permdock.config.ts up to the workspace root, so supabase.hook cannot read its tenant claim or sessions block",
      fix: "set betterSupabase.config in permdock.config.ts to the better-supabase.config.* path",
    });
  }
  return findings;
}

type Provider = Pick<
  ReturnType<typeof authorizationProvider>,
  "roleSources" | "suspension" | "platformRoles" | "tokenHook" | "actionKeys"
>;

/**
 * The provider better-supabase would get, built as `supabase inspect` builds
 * the manifest.
 */
async function providerOf(input: DoctorInput): Promise<Provider | undefined> {
  const policy = await policyOf(input);
  if (policy === undefined) {
    return undefined;
  }
  const files = filesOf(input);
  const path = catalogPath(input.config, input.cwd);
  try {
    const scopes = scopeList(policy.scopes);
    const config = await withSchemaDefaults(
      input.cwd,
      input.config,
      policy,
      input.schemaTables?.(),
    );
    const manifest = hooklessDatabase(input.config)
      ? supabaseDatabaseManifest(scopes, config, {}, policy)
      : supabaseHookManifest(scopes, config, {}, policy);
    return authorizationProvider({
      manifest,
      ...(files.exists(path) ? { catalog: files.read(path) } : {}),
    });
  } catch {
    return undefined;
  }
}

function at(value: unknown, ...keys: readonly string[]): unknown {
  let current = value;
  for (const key of keys) {
    current = isRecord(current) ? current[key] : undefined;
  }
  return current;
}

/**
 * `value` in the form two equal settings share, as better-supabase's BS427
 * compares them: object keys sorted, runs of whitespace collapsed, a cast on
 * `null` dropped and an unquoted SQL name lower-cased.
 */
function sqlShape(value: unknown): unknown {
  if (typeof value === "string") {
    return value
      .replaceAll(/\bnull::\w+/gu, "null")
      .replaceAll(/\s+/gu, " ")
      .trim()
      .replaceAll(/"[^"]*"|[A-Za-z_][\w$]*/gu, (token) =>
        token.startsWith('"') ? token : token.toLowerCase(),
      );
  }
  if (Array.isArray(value)) {
    return value.map((item) => sqlShape(item));
  }
  return isRecord(value)
    ? Object.fromEntries(
        Object.keys(value)
          .toSorted()
          .map((key) => [key, sqlShape(value[key])]),
      )
    : value;
}

function sameShape(a: unknown, b: unknown): boolean {
  return isDeepStrictEqual(sqlShape(a), sqlShape(b));
}

/**
 * The config values better-supabase would otherwise fill from the provider with
 * the same value: a role source's `through`, and a suspension row under
 * `blocks.permissions.model: "provider"`. A different value overrides the
 * provider, so it stays. `platformRoles` counts only when every key equals the
 * provider's: a different scope or a `through.where` narrows it.
 */
function restated(
  config: Record<string, unknown>,
  provider: Provider | undefined,
): readonly string[] {
  const names: string[] = [];
  const through = at(config, "blocks", "memberships", "options", "roleThrough");
  if (
    through !== undefined &&
    (provider?.roleSources ?? []).some((source) =>
      sameShape(source.role.through, through),
    )
  ) {
    names.push("blocks.memberships.options.roleThrough");
  }
  const platformRoles = at(
    config,
    "blocks",
    "invitations",
    "options",
    "platformRoles",
  );
  if (
    platformRoles !== undefined &&
    provider?.platformRoles !== undefined &&
    sameShape(platformRoles, provider.platformRoles)
  ) {
    names.push("blocks.invitations.options.platformRoles");
  }
  if (at(config, "blocks", "permissions", "model") === "provider") {
    for (const subject of ["tenant", "user"] as const) {
      const value = at(config, "blocks", "permissions", "disabled", subject);
      const supplied = provider?.suspension?.[subject];
      if (value !== undefined && sameShape(value, supplied)) {
        names.push(`blocks.permissions.disabled.${subject}`);
      }
    }
  }
  const claimsHook = at(
    config,
    "blocks",
    "impersonation",
    "options",
    "claimsHook",
  );
  if (
    typeof claimsHook === "string" &&
    provider?.tokenHook !== undefined &&
    sameShape(claimsHook, provider.tokenHook.function)
  ) {
    names.push("blocks.impersonation.options.claimsHook");
  }
  return names;
}

/** A `blocks.<block>.permissions.<action>` entry equal to the provider's key. */
type RestatedKey = { readonly block: string; readonly action: string };

function restatedKeys(
  config: Record<string, unknown>,
  provider: Provider | undefined,
): readonly RestatedKey[] {
  const keys: RestatedKey[] = [];
  const blocks = at(config, "blocks");
  for (const [block, entry] of Object.entries(isRecord(blocks) ? blocks : {})) {
    const permissions = at(entry, "permissions");
    for (const [action, key] of Object.entries(
      isRecord(permissions) ? permissions : {},
    )) {
      const supplied = provider?.actionKeys?.blocks?.[block]?.[action];
      if (
        typeof key === "string" &&
        supplied !== undefined &&
        key === supplied
      ) {
        keys.push({ block, action });
      }
    }
  }
  return keys;
}

/**
 * A repeated block key: an error to remove once the installed better-supabase
 * reads the provider's key for that block, else a note to keep it, with the
 * release from which it can go.
 */
function restatedKeyFinding(
  { block, action }: RestatedKey,
  installed: string | undefined,
): DoctorFinding {
  const name = `blocks.${block}.permissions.${action}`;
  const registry = SUBJECT_REGISTRY_BLOCKS.has(block);
  const from = registry
    ? SUBJECT_REGISTRY_KEYS_FROM_PROVIDER
    : BLOCK_KEYS_FROM_PROVIDER;
  if (from !== undefined && atLeast(installed, from)) {
    return {
      code: "PD094",
      severity: "error",
      target: name,
      message: `better-supabase config sets ${name}, which the provider supplies`,
      fix: `delete ${name} from the better-supabase config`,
    };
  }
  const release =
    from === undefined
      ? `the better-supabase release whose subject registry reads the provider's actionKeys for ${block}`
      : `better-supabase ${from}`;
  const reads = registry
    ? `the ${block} block's subject registry`
    : "some of this block's functions";
  return {
    code: "PD094",
    severity: "info",
    target: name,
    message: `better-supabase config sets ${name} to the key the provider supplies, but with better-supabase ${installed ?? "(not installed)"} ${reads} read the key from the config only, so removing it changes the key they check`,
    fix: `keep ${name}; it can go from ${release} on`,
  };
}

/**
 * A suspension written as a `"schema.table.column"` string where the provider
 * supplies the `{ table, id, disabledAt }` row. They differ on a user or tenant
 * with no row: the row form refuses it, the column string lets it through.
 */
function suspensionForms(
  config: Record<string, unknown>,
  provider: Provider | undefined,
): readonly DoctorFinding[] {
  const findings: DoctorFinding[] = [];
  for (const subject of ["tenant", "user"] as const) {
    const value = at(config, "blocks", "permissions", "disabled", subject);
    const supplied = provider?.suspension?.[subject];
    if (typeof value !== "string" || !isRecord(supplied)) {
      continue;
    }
    const name = `blocks.permissions.disabled.${subject}`;
    findings.push({
      code: "PD094",
      severity: "warning",
      target: name,
      message: `better-supabase config sets ${name} to the column string ${value}, and the provider supplies the row form: with the string a ${subject} with no row passes better-supabase's block functions, while PermDock's policies refuse it`,
      fix: `delete ${name} from the better-supabase config, so both libraries refuse a ${subject} with no row; the rendered block functions change, so review the next migration`,
    });
  }
  return findings;
}

/**
 * PD094: the better-supabase config restates a value the provider already
 * supplies, so the two copies drift.
 */
export async function pd094(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const config = await betterSupabaseConfig(lookupOf(input));
  if (config === undefined) {
    return [];
  }
  const provider = await providerOf(input);
  const names = restated(config, provider);
  const keys = restatedKeys(config, provider);
  const installed =
    keys.length === 0 ? undefined : installedBetterSupabase(input.cwd);
  return [
    ...names.map((name) => ({
      code: "PD094",
      severity: "error" as const,
      target: name,
      message: `better-supabase config sets ${name}, which the provider supplies`,
      fix: `delete ${name} from the better-supabase config`,
    })),
    ...keys.map((key) => restatedKeyFinding(key, installed)),
    ...suspensionForms(config, provider),
  ];
}

const SUPABASE_FACTORY =
  /import\s+(?!type\b)(?:[^;'"]*?\{[^}]*\bdefinePermDock\b[^}]*\}[^;'"]*?)from\s+["']permdock\/supabase["']/u;

/**
 * PD100: a source file imports `definePermDock` from `permdock/supabase` while
 * a better-supabase config exists. Two factories mean two version, instance and
 * subject caches; `definePermDock` from `permdock/better-supabase` is the one
 * factory for an app with both adapters.
 */
export async function pd100(
  input: DoctorInput,
  sources: readonly DoctorSource[],
): Promise<readonly DoctorFinding[]> {
  const config = await betterSupabaseConfig(lookupOf(input));
  if (config === undefined) {
    return [];
  }
  return sources
    .filter((source) => SUPABASE_FACTORY.test(source.text))
    .map((source) => ({
      code: "PD100",
      severity: "error" as const,
      target: source.file,
      message: `${source.file} imports definePermDock from permdock/supabase while a better-supabase config exists, so the app keeps two caches`,
      fix: "import definePermDock from permdock/better-supabase, pass it the subject options, and hand the result to permdock/supabase/middleware createPermDock",
    }));
}
