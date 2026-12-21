import type { Seeds } from "../core/seeds.ts";
import type { PowerSyncConfig } from "./types-powersync.ts";
import type { RlsConfig } from "./types-rls.ts";
import type { SupabaseConfig } from "./types-supabase.ts";

export type CollectConfig = {
  readonly srcPath?: readonly string[];
  readonly out?: string;
  readonly barrel?: boolean | string;
};

export type CatalogConfig = { readonly out?: string };

export type DoctorConfig = {
  /**
   * Directories or globs the source checks read (PD001, PD002, PD007 to PD015,
   * PD044 and the other checks over files), default `collect.srcPath`. The
   * catalog `collect` writes still comes from `collect.srcPath`, and PD004
   * compares the catalog on disk with that one.
   */
  readonly srcPath?: readonly string[];
  readonly sensitiveActions?: readonly string[];
  readonly memberships?: string;
  /**
   * A JSON fixture `{ credentials?, settings? }` of API-key credentials and
   * per-tenant settings (the `memorySettingsSource` input) for PD029.
   */
  readonly credentials?: string;
  /**
   * Globs or directories whose files are client entries for PD001, for
   * frameworks with no `'use client'` convention.
   */
  readonly clientEntries?: readonly string[];
  /**
   * Globs or directories of SQL migrations PD022 scans for views; defaults to
   * the usual migration folders.
   */
  readonly migrations?: readonly string[];
  /**
   * A JSON array of sample decoded token claims; PD039 measures each
   * `supabase.hook.claims` entry in it.
   */
  readonly claims?: string;
  /**
   * Functions that build an object once and keep it; PD080 and PD081 skip a
   * factory call passed to one of them, as in `once(() => claimsFirst(...))`.
   */
  readonly cacheHelpers?: readonly string[];
  /**
   * Functions of the app that check a permission before a Server Action runs,
   * such as a wrapper around `protectAction`. PD116 passes an export that calls
   * one, by name or as a member, next to PermDock's own guards. `*` matches any
   * identifier characters: `"tenant*Action"`. The doctor trusts the list: it
   * does not read what the function does.
   */
  readonly actionGuards?: readonly string[];
  /**
   * The project is, or is part of, a high-risk AI system under the EU AI Act.
   * PD168 then checks that `aiRecordSink` records its decisions and its
   * approvals. Only you can answer whether the Act applies, so it is off until
   * you set it.
   */
  readonly aiRecords?: boolean;
  /**
   * A JSON file of accepted findings, relative to the project root, in
   * better-supabase's grouped form `[{ code, reason, targets }]`. Every entry
   * needs a reason, an entry that matches no finding is an error, and `permdock
   * doctor --update-baseline` rewrites it.
   */
  readonly baseline?: string;
  /** The lowest severity that exits 1; default `error`. `--fail-on` wins. */
  readonly failOn?: "error" | "warning";
  /**
   * The severity of every finding of one check, by code: `'off'` skips the
   * check, `'info'`, `'warning'` or `'error'` replaces the severity the check
   * reports. A code no check has is a config error.
   */
  readonly severity?: Readonly<Record<string, DoctorSeverityOverride>>;
  /**
   * PD131 reports a table with more than `max` policies for one command and
   * `authenticated`; default 4, better-supabase's `doctor.policies.max`.
   */
  readonly policies?: { readonly max?: number };
};

/** `doctor.severity` value: a finding severity, or `'off'` to skip the check. */
export type DoctorSeverityOverride = "off" | "info" | "warning" | "error";

/**
 * Byte budgets, in bytes of JSON. `permdock generate --check` and doctor PD132
 * fail over one.
 */
export type BudgetsConfig = {
  /** `clientBundle(policy)`, the module `permdock gen --kind bundle` writes. */
  readonly bundle?: number;
  /**
   * The snapshot of the role with the most grants, holding `memberships`
   * memberships (default 3).
   */
  readonly snapshot?: { readonly bytes: number; readonly memberships?: number };
  /**
   * The `memberships` claim of a user with `snapshot.memberships` memberships
   * of one role each.
   */
  readonly claims?: number;
};

/** Route handler metadata discovered alongside an OpenAPI document. */
export type OpenApiAnnotateRouteInfo = {
  /** Workspace-relative route file path. */
  readonly file: string;
  /** Full source text of the route module. */
  readonly source: string;
  /** Source slice of this exported HTTP method's declaration. */
  readonly declarationSource: string;
  /** `@permission` tag on this handler, when present. */
  readonly permission?: string;
  /** `@permissionCheck` tag on this handler, when present. */
  readonly check?: "kernel" | "handler";
  /** `@oauthScopes` tag on this handler, when present. */
  readonly oauthScopes?: readonly string[];
};

/** One operation or discovered route handler evaluated by `openapi.annotate`. */
export type OpenApiAnnotateOperation = {
  /** `"METHOD /path"` key. */
  readonly key: string;
  readonly method: string;
  readonly path: string;
  readonly operationId?: string;
  readonly permission?: string;
  readonly oauthScopes?: readonly string[];
  readonly enforcement: "kernel" | "handler";
  /** True when `path` falls under `openapi.tenantPaths` (or `--tenant-path`). */
  readonly tenant: boolean;
  /** True when the operation is present in the OpenAPI document. */
  readonly inDocument: boolean;
  /** Discovered route handler matching `method` and `path`, when scanned. */
  readonly route?: OpenApiAnnotateRouteInfo;
};

/** One exported `Record<string, OperationEntry>` in `openapi.annotate.exports`. */
export type OpenApiAnnotateExport = {
  /** Selects operations or discovered route handlers for this record. */
  readonly select: (operation: OpenApiAnnotateOperation) => boolean;
  /**
   * `"entry"` emits the full `OperationEntry` (permission, operationId,
   * oauthScopes, enforcement); `"scope"` emits `{}` for method-default OAuth
   * scope maps. Default `"entry"`.
   */
  readonly shape?: "entry" | "scope";
};

/** Options for `permdock openapi annotate --doc`. */
export type OpenApiAnnotateConfig = {
  /**
   * `"module"` (default) writes `operations = operationPermissions(...)`;
   * `"entries"` writes named `Record<string, OperationEntry>` exports.
   */
  readonly output?: "module" | "entries";
  /** Default output file when `--out` is omitted. */
  readonly out?: string;
  /**
   * How to handle an OpenAPI operation with no permission, no OAuth scopes and
   * neither `security: []` nor `x-permdock-enforcement: handler`: `"error"`
   * (default) fails the run; `"skip"` omits it from permission entries.
   */
  readonly onNoPermission?: "error" | "skip";
  /**
   * Fail with an error when a permission-bearing operation has no `operationId`
   * (default `false`, which warns).
   */
  readonly requireOperationId?: boolean;
  /**
   * Reject `x-permdock-enforcement: handler` on operations outside
   * `openapi.tenantPaths` when set to `"tenant"`. Default `"any"`.
   */
  readonly handlerEnforcementScope?: "any" | "tenant";
  /**
   * Globs of App Router route modules to inventory alongside the OpenAPI
   * document, including unannotated handlers and routes omitted from the public
   * document.
   */
  readonly routes?: readonly string[];
  /**
   * Path prefix stripped from discovered route file paths before joining with
   * the OpenAPI document, such as `"/api"`.
   */
  readonly routesBase?: string;
  /**
   * Named `Record<string, OperationEntry>` exports emitted when `output:
   * "entries"`. Exports are independent and may overlap.
   */
  readonly exports?: Readonly<Record<string, OpenApiAnnotateExport>>;
  /**
   * Specifier for the `permissions` import in the generated module. Defaults to
   * the relative path from the output file to the configured `permissions`
   * module.
   */
  readonly permissionsImport?: string;
};

export type OpenApiConfig = {
  readonly doc?: readonly string[];
  /**
   * `"<module>#<export>"` of an `operationPermissions(...)` result (the export
   * defaults to `operations`); `permdock doctor` checks it against `doc`
   * (PD091).
   */
  readonly operations?: string;
  /** Path templates whose operations need an entry, such as `/orgs/{orgId}`. */
  readonly tenantPaths?: readonly string[];
  /** A prefix the documents' paths carry and the `operations` keys do not. */
  readonly base?: string;
  /**
   * `"kernel"` checks coverage against the operations the kernel enforces and
   * leaves out those marked `x-permdock-enforcement: handler`.
   */
  readonly enforcement?: "kernel";
  /** Configuration for `permdock openapi annotate --doc`. */
  readonly annotate?: OpenApiAnnotateConfig;
};

export type PermDockConfig = {
  readonly permissions?: string;
  readonly policy?: string;
  /**
   * A module exporting the `defineOperations` map as `operations` or default;
   * `collect` writes it to the catalog's `operations`.
   */
  readonly operations?: string;
  readonly collect?: CollectConfig;
  readonly catalog?: CatalogConfig;
  readonly openapi?: OpenApiConfig;
  readonly rls?: RlsConfig;
  /**
   * Where better-supabase's config lives, when it is not found from
   * `permdock.config.ts` up to the workspace root. `enabled: false` keeps
   * PermDock's own hook defaults in a project that does not use better-supabase
   * while another package of the workspace does.
   */
  readonly betterSupabase?: {
    readonly config?: string;
    readonly enabled?: boolean;
  };
  readonly supabase?: SupabaseConfig;
  readonly powersync?: PowerSyncConfig;
  readonly doctor?: DoctorConfig;
  readonly gen?: GenConfig;
  readonly budgets?: BudgetsConfig;
  /**
   * Generate plugins, in `definePlugin` order. `after` reorders them. An empty
   * list writes the core outputs only.
   */
  readonly plugins?: readonly unknown[];
  /**
   * `defineSeeds` output. Defaults become a data migration. Fixtures become
   * `supabase/seeds/permdock.sql`. `rls.seeds` still chooses `'function'` or
   * `'view'` for the compiled `role_permissions` rows.
   */
  readonly seeds?: Seeds;
};

/** What `permdock gen --kind` writes. */
export type GenKind =
  | "zod"
  | "valibot"
  | "arktype"
  | "json-schema"
  | "standard-schema"
  | "constants"
  | "types"
  | "sql"
  | "factories"
  | "react"
  | "vue"
  | "svelte"
  | "solid"
  | "messages"
  | "bundle"
  | "client";

/** `permdock gen` input. */
export type GenConfig = {
  /** The directory the generated files go to; default `src/permdock`. */
  readonly out?: string;
  /**
   * The kinds `permdock gen` writes without `--kind`; default `['constants',
   * 'types', 'sql']`. `zod`, `valibot` and `factories` add `types`, which they
   * import.
   */
  readonly kinds?: readonly GenKind[];
  /**
   * Also write `fields.ts`: `<resource>Fields` per resource, with each field's
   * `label`, `required`, enum `options` and bounds, for forms. A form page
   * imports it; a validator page does not.
   */
  readonly fields?: boolean;
  /** Zod output settings. */
  readonly zod?: {
    /** `zod/mini` writes the functional, tree-shakeable API; default `zod`. */
    readonly specifier?: "zod" | "zod/mini";
  };
};
