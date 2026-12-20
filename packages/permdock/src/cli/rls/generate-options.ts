import type { SplitPart } from "../core/output-files.ts";
import type { SqlConnect } from "../pg.ts";
import type { SchemaWrite } from "../sql/schema-writes.ts";
import type {
  CliIo,
  PermDockConfig,
  RlsDialect,
  RlsTarget,
  SupabaseSchemas,
} from "../types.ts";
import type { RbacAuthorizeMode } from "./rbac.ts";

import { parseSplit } from "../core/output-files.ts";

export type RlsGenerateInput = {
  readonly cwd: string;
  readonly config: PermDockConfig;
  readonly target: RlsTarget;
  readonly dialect: RlsDialect;
  readonly out?: string;
  readonly from?: string;
  /**
   * `--project`: rebuild the policy with `policyFromCatalog` from the Cloud
   * project's pushed catalog and policy.
   */
  readonly project?: string;
  /** The Cloud API base URL `project` is read from. */
  readonly url?: string;
  readonly json?: boolean;
  readonly memberships?: string;
  readonly rbac: boolean;
  readonly rbacSchema?: string;
  readonly authorize?: RbacAuthorizeMode;
  readonly check: boolean;
  readonly skipClosures: boolean;
  readonly inlineFunctions: boolean;
  readonly force?: boolean;
  readonly gucPrefix?: string;
  readonly policyPerRole?: boolean;
  readonly policyName?: string;
  readonly tenantType?: string;
  readonly customRoles?: boolean;
  readonly capabilities?: boolean;
  readonly fields?: string;
  readonly fieldsColumn?: boolean | string;
  readonly revokeColumns?: boolean;
  /**
   * `--split helpers,seeds,policies,hook`: one file per part, `{part}` in `out`
   * naming it.
   */
  readonly split?: string;
  /** `--schemas`; default from `resolveSchemas`. */
  readonly schemas?: SupabaseSchemas;
  /**
   * With `helpersOnly` and `rls.readOnlyActors`: the tables whose schema files
   * hold a permissive client write policy, which get a read-only actor guard.
   */
  readonly schemaWrites?: readonly SchemaWrite[];
  /**
   * Hand-written SQL texts from the project's schema folder used to retain
   * referenced helpers under `rls.helpersProfile: "minimal"`.
   */
  readonly externalSql?: readonly string[];
  /**
   * migra only: the privileges `supabase db diff` drops go here (`-` prints
   * them); needs the `helpers` or `hook` part.
   */
  readonly grantsOut?: string;
  /**
   * The `seeds` part goes here instead of `{part}` in `out` (`-` prints it), so
   * it can be a versioned migration. A directory (ending in `/`, or existing)
   * gets a new `<version>_permdock_seeds.sql` only when the rows changed.
   */
  readonly seedsOut?: string;
  /**
   * `--no-seeds`: the `seeds` part is not written; the project seeds
   * `role_permissions` itself.
   */
  readonly noSeeds?: boolean;
  /**
   * The `rls.customRoles.from` copy goes here (`-` prints it). A directory gets
   * a new `<version>_permdock_backfill.sql` only when the copy changed.
   */
  readonly backfillOut?: string;
  /**
   * Only the helpers, their seeds and the scaffold: no table policies, for a
   * project whose policies are hand-written.
   */
  readonly helpersOnly?: boolean;
  /**
   * Legacy-named wrappers over the helpers, one per `rls.migrate.helpers`
   * entry.
   */
  readonly shims?: boolean;
  /** `false` returns the SQL and its policies without touching `out`. */
  readonly write?: boolean;
  /**
   * With `write: false`, also return the files that would be written. A refusal
   * from the file plan replaces the success result.
   */
  readonly listFiles?: boolean;
  /**
   * `--db-url-stdin`: index suggestions leave out what the database already
   * indexes or lacks.
   */
  readonly db?: string;
  readonly connect?: SqlConnect;
  readonly io: CliIo;
};

/** A flag or config combination the RLS generator refuses with exit code 2. */
export type Refusal = { readonly refusal: string };

export function isRefusal(value: object): value is Refusal {
  return "refusal" in value;
}

export type GenerateOptions = {
  readonly fieldsMode: "views" | "mask" | undefined;
  readonly fieldsColumn: boolean | string | undefined;
  readonly revokeColumns: boolean;
  /** `rls.fieldWrites`. */
  readonly fieldWrites: boolean;
};

/** The checks that need no policy: `--fields` and `--revoke-columns`. */
export function generateOptions(
  input: RlsGenerateInput,
): GenerateOptions | Refusal {
  const rls = input.config.rls;
  const fieldsMode = input.fields ?? rls?.fields;
  if (
    fieldsMode !== undefined &&
    fieldsMode !== "views" &&
    fieldsMode !== "mask"
  ) {
    return { refusal: `rls.fields must be views or mask (got ${fieldsMode})` };
  }
  const fieldsColumn = input.fieldsColumn ?? rls?.fieldsColumn;
  if (
    fieldsColumn !== undefined &&
    fieldsColumn !== false &&
    fieldsMode === undefined
  ) {
    return { refusal: "rls.fieldsColumn needs rls.fields views or mask" };
  }
  if (typeof fieldsColumn === "string" && fieldsColumn.trim() === "") {
    return { refusal: "rls.fieldsColumn must be a non-empty column name" };
  }
  const revokeColumns =
    input.revokeColumns === true || rls?.revokeColumns === true;
  if (revokeColumns && fieldsMode === undefined) {
    return { refusal: "rls.revokeColumns needs rls.fields views or mask" };
  }
  return {
    fieldsMode,
    fieldsColumn: fieldsColumn === false ? undefined : fieldsColumn,
    revokeColumns,
    fieldWrites: rls?.fieldWrites === true,
  };
}

/**
 * Whether `--split` names `part`, which then leaves the helpers or the
 * warnings.
 */
export function splitsPart(raw: string | undefined, part: SplitPart): boolean {
  const split = parseSplit(raw);
  return typeof split !== "string" && split?.includes(part) === true;
}
