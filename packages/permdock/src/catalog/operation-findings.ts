import type { OperationRisk } from "../core/operation-risks.ts";
import type { CatalogFinding } from "../core/sink.ts";
import type { CatalogOperation } from "./types.ts";

import { OPERATION_RISKS } from "../core/operation-risks.ts";

function rank(risk: OperationRisk | undefined): number {
  return OPERATION_RISKS.indexOf(risk ?? "low");
}

/** What `operationFindings` reads of a catalog: a `CatalogDocument` fits. */
type OperationCatalog = {
  readonly permissions: readonly {
    readonly key: string;
    readonly approvals?: readonly unknown[];
  }[];
  readonly operations?: readonly CatalogOperation[];
};

function requiresApproval(
  catalog: OperationCatalog,
  permission: string,
): boolean {
  const found = catalog.permissions.find((entry) => entry.key === permission);
  return (found?.approvals?.length ?? 0) > 0;
}

function reversible(operation: CatalogOperation): boolean {
  return (
    operation.meta.reversible === true ||
    (operation.meta.undoWindow !== undefined &&
      operation.meta.reversible !== false)
  );
}

/**
 * Operations, matched by name, whose `meta.risk` rose, whose permission stopped
 * requiring approval or which stopped being reversible between two catalogs. A
 * new or removed operation is not a finding.
 */
export function operationFindings(
  previous: OperationCatalog,
  next: OperationCatalog,
): readonly CatalogFinding[] {
  const before = new Map(
    (previous.operations ?? []).map((operation) => [operation.name, operation]),
  );
  const findings: CatalogFinding[] = [];
  for (const operation of next.operations ?? []) {
    const old = before.get(operation.name);
    if (old === undefined) {
      continue;
    }
    if (rank(operation.meta.risk) > rank(old.meta.risk)) {
      findings.push({
        code: "operation-risk-raised",
        operation: operation.name,
        permission: operation.permission,
        previous: old.meta.risk ?? "low",
        risk: operation.meta.risk ?? "low",
      });
    }
    if (
      requiresApproval(previous, old.permission) &&
      !requiresApproval(next, operation.permission)
    ) {
      findings.push({
        code: "operation-approval-removed",
        operation: operation.name,
        permission: operation.permission,
      });
    }
    if (reversible(old) && !reversible(operation)) {
      findings.push({
        code: "operation-reversibility-removed",
        operation: operation.name,
        permission: operation.permission,
      });
    }
  }
  return findings;
}
