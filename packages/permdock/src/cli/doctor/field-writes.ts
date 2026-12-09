import type { Policy } from "../../index.ts";
import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";
import type { RlsActions } from "../types.ts";

import { jsonSchemaOf } from "../catalog-doc.ts";
import { FIELD_WRITES } from "../rls/field-writes.ts";
import { commandFor, tableFor } from "../sql/compile.ts";
import { tableKey } from "../sql/deciding-columns.ts";
import { tableNames } from "../sql/tables.ts";
import { triggeredTables } from "./assignments.ts";
import { policyOf } from "./inputs.ts";

/**
 * Columns of `resource` a field-limited write grant can refuse: missing from an
 * allow's list, or on a deny's.
 */
function restrictedColumns(
  policy: Policy,
  resource: string,
  actions: RlsActions | undefined,
): readonly string[] {
  const writes = policy.grants.filter((grant) => {
    const command = commandFor(grant.permission.action, actions);
    return (
      grant.permission.resource === resource &&
      grant.fields !== undefined &&
      (command === "update" || command === "insert")
    );
  });
  const node = policy.resources.get(resource);
  const schema = node === undefined ? null : jsonSchemaOf(node);
  // SAFETY: schema was checked to be a non-null object; properties stays unknown.
  const properties =
    schema !== null && typeof schema === "object"
      ? (schema as { readonly properties?: unknown }).properties
      : undefined;
  const columns =
    properties !== null && typeof properties === "object"
      ? Object.keys(properties)
      : [...new Set(writes.flatMap((grant) => grant.fields ?? []))];
  return columns.filter((column) =>
    writes.some((grant) =>
      grant.effect === "deny"
        ? (grant.fields ?? []).includes(column)
        : !(grant.fields ?? []).includes(column),
    ),
  );
}

/**
 * PD160: `rls.fieldWrites` guards a table whose `update` or `create` grants
 * limit fields, but no migration or the RLS generator output creates its
 * `_permdock_field_writes` trigger, so a client may write any column there.
 */
export async function pd160(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const rls = input.config.rls;
  if (rls?.fieldWrites !== true) {
    return [];
  }
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const resources = [
    ...new Set(
      policy.grants
        .filter((grant) => grant.fields !== undefined)
        .map((grant) => grant.permission.resource),
    ),
  ].toSorted();
  const found = triggeredTables(input, FIELD_WRITES.trigger);
  const findings: DoctorFinding[] = [];
  for (const resource of resources) {
    const columns = restrictedColumns(policy, resource, rls.actions);
    if (columns.length === 0 || rls.tables?.[resource] === false) {
      continue;
    }
    const table = tableFor(resource, tableNames(rls.tables));
    if (!found.has(tableKey(table))) {
      findings.push({
        code: "PD160",
        severity: "warning",
        message: `rls.fieldWrites guards ${columns.join(", ")} on ${table}, but no migration creates its ${FIELD_WRITES.trigger} trigger, so a client that may update ${table} may write those columns`,
        fix: "run permdock generate --only rls and apply its output in a migration, or set rls.out or doctor.migrations to where it lives",
      });
    }
  }
  return findings;
}
