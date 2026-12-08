import type { DoctorFiles, DoctorFinding } from "../shared/doctor-types.ts";
import type { PermDockConfig } from "../types.ts";

import { nodeFiles } from "../shared/doctor-files.ts";
import { createdFunctions, isSupabase, migrationStatements } from "./sql.ts";

/** The tenant table the outer filter of `suspended_in_for` keeps suspended. */
const OUTER =
  /\n\s*and not exists \(select 1 from ("[^"]+"\."[^"]+"|"[^"]+"|[\w.]+) s where s\.\S+::text = x\.tenant/u;

/**
 * PD145: the newest `suspended_in_for` in the migrations filters its entries by
 * the same tenant table whose suspended rows the outer query keeps, so the
 * `suspended_in` claim is always empty. PermDock 0.40 and earlier generated it
 * for a membership source that declares the tenant suspension itself.
 */
export function pd145(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): readonly DoctorFinding[] {
  if (!isSupabase(files, cwd, config)) {
    return [];
  }
  const latest = createdFunctions(
    migrationStatements(files, cwd, config),
  ).findLast((fn) => fn.key.endsWith(".suspended_in_for"));
  if (latest === undefined) {
    return [];
  }
  const outer = OUTER.exec(latest.text);
  const table = outer?.[1];
  if (outer === null || table === undefined) {
    return [];
  }
  const inner = latest.text.slice(0, outer.index);
  const escaped = table.replaceAll(/[.*+?^${}()|[\]\\]/gu, String.raw`\$&`);
  const filtered = new RegExp(
    String.raw`\n\s*and \([^()\n]+ is null or exists \(select 1 from ${escaped} s where`,
    "u",
  );
  if (!filtered.test(inner)) {
    return [];
  }
  return [
    {
      code: "PD145",
      severity: "error",
      target: latest.key,
      message: `${latest.key} (${latest.file}:${String(latest.line)}) drops the rows of a suspended tenant in its membership read and then keeps only suspended tenants, so the suspended_in claim is always empty`,
      fix: "regenerate the hook with `permdock generate`, which runs the plugin that writes it (`supabaseHook`, or `rls` with `rls.split`): the reader now reads each source without its tenant suspension filter",
    },
  ];
}
