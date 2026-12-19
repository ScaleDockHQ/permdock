import type { AuthorizationProvider } from "better-supabase/contract";

import type { SupabaseManifestRls } from "../supabase/manifest.ts";

/** The provider entries better-supabase's `providerReads` and blocks read. */
export type ProviderReads = Pick<
  AuthorizationProvider,
  "fieldWrites" | "fieldViews" | "readLogged"
>;

type ReadLogged = NonNullable<AuthorizationProvider["readLogged"]>[string];

/** The `42501` hint of `permdock_<table>_field_writes`. */
const FIELD_WRITE_HINT = "field-not-writable";

/**
 * `fieldWrites`, `fieldViews` and `readLogged` from the manifest's
 * `rls.fieldWrites`, `rls.fieldViews` and `rls.loggedReads`, keyed by
 * `schema.table`. A logged resource with more or fewer than one read permission
 * is left out with a problem: its read function takes one key, and
 * better-supabase sends every read with the entry's key.
 */
export function providerReadsOf(
  rls: SupabaseManifestRls,
  problems: string[],
): ProviderReads {
  const fieldWrites =
    rls.fieldWrites === undefined || rls.fieldWrites.length === 0
      ? undefined
      : Object.fromEntries(
          rls.fieldWrites.map((entry) => [
            entry.table,
            { columns: entry.columns, hint: FIELD_WRITE_HINT },
          ]),
        );
  const fieldViews =
    rls.fieldViews === undefined || rls.fieldViews.length === 0
      ? undefined
      : Object.fromEntries(
          rls.fieldViews.map((entry) => [
            entry.table,
            {
              view: entry.view,
              ...(entry.fieldsColumn === undefined
                ? {}
                : { fieldsColumn: entry.fieldsColumn }),
            },
          ]),
        );
  const logged: [string, ReadLogged][] = [];
  for (const entry of rls.loggedReads ?? []) {
    const [permission, ...rest] = entry.permissions;
    if (permission === undefined || rest.length > 0) {
      problems.push(
        `${entry.resource} logs reads and has ${entry.permissions.length === 0 ? "no read permission" : `the read permissions ${entry.permissions.join(", ")}`}; readLogged takes one, so ${entry.table} is left out and better-supabase does not route its reads through ${entry.function}.`,
      );
      continue;
    }
    logged.push([entry.table, { function: entry.function, permission }]);
  }
  return {
    ...(fieldWrites === undefined ? {} : { fieldWrites }),
    ...(fieldViews === undefined ? {} : { fieldViews }),
    ...(logged.length === 0 ? {} : { readLogged: Object.fromEntries(logged) }),
  };
}
