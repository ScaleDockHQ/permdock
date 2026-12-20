import type { Policy } from "../../index.ts";
import type { SupabaseManifestTableRead } from "../../supabase/manifest.ts";
import type { CollectOutcome } from "../collect.ts";
import type { SchemaTables } from "../sql/schema-tables.ts";
import type { PermDockConfig } from "../types.ts";

/** `info` is a hint: `--fail-on warning` never fails on it. */
export type DoctorSeverity = "error" | "warning" | "info";

export type DoctorFinding = {
  readonly code: string;
  readonly severity: DoctorSeverity;
  readonly message: string;
  readonly fix: string;
  /**
   * What the finding is about, stable across runs: a permission key, a
   * `file:line`, a table. `runDoctor` derives it from the message when a check
   * sets none; the finding's id is `<code>:<target>`.
   */
  readonly target?: string;
};

/** A finding as `runDoctor` reports it. */
export type ReportedFinding = DoctorFinding & {
  readonly target: string;
  readonly id: string;
};

export type DoctorSource = { readonly file: string; readonly text: string };

/** The file reads a check makes, by absolute path. */
export type DoctorFiles = {
  readonly exists: (path: string) => boolean;
  /** The file's UTF-8 text; throws when it cannot be read. */
  readonly read: (path: string) => string;
  /** The entry names of a directory. */
  readonly list: (path: string) => readonly string[];
  readonly isDirectory: (path: string) => boolean;
  /**
   * True when backed by the local filesystem, so `sqlFileFacts` stat stamps
   * match.
   */
  readonly disk?: true;
};

/**
 * What a check reads. `runDoctor` passes the memoised loads of one `Project`; a
 * check called without them loads the policy or runs the collect itself.
 */
export type DoctorInput = {
  readonly cwd: string;
  readonly config: PermDockConfig;
  /** Defaults to `node:fs` (`nodeFiles`). */
  readonly files?: DoctorFiles;
  /** The configured policy, or `undefined` when unset or unloadable. */
  readonly policy?: () => Promise<Policy | undefined>;
  /** `collect --check` over the project. */
  readonly collected?: () => Promise<CollectOutcome>;
  readonly schemaTables?: () => Promise<SchemaTables>;
  readonly manifestTableReads?: () => Promise<
    readonly SupabaseManifestTableRead[]
  >;
};
