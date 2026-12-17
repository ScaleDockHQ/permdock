import type { Grant } from "../../core/policy-types.ts";
import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";

import { grantList } from "../../core/policy.ts";
import { policyOf } from "./inputs.ts";

function isAnonymousGrant(grant: Grant): boolean {
  // SAFETY: `to` is one grantee or a readonly list; Array.isArray does not narrow readonly arrays.
  const items = (Array.isArray(grant.to) ? grant.to : [grant.to]) as readonly {
    readonly kind: string;
  }[];
  return items.some((item) => item.kind === "anyone");
}

function isReadGrant(grant: Grant): boolean {
  return (
    grant.effect === "allow" &&
    (grant.permission.action === "read" ||
      grant.permission.action === "list" ||
      grant.permission.meta.readOnly === true)
  );
}

function classedFieldsOf(
  fieldClasses: Readonly<Record<string, readonly string[]>> | undefined,
): ReadonlyMap<string, string> {
  const out = new Map<string, string>();
  if (fieldClasses === undefined) {
    return out;
  }
  for (const [className, fields] of Object.entries(fieldClasses)) {
    for (const field of fields) {
      if (!out.has(field)) {
        out.set(field, className);
      }
    }
  }
  return out;
}

/**
 * PD169: an anonymous read grant targets a resource that does not declare
 * `publicFields`. Without an explicit anonymous allowlist, a column added to
 * the table later becomes readable to unauthenticated callers.
 */
export async function pd169(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const findings = new Map<string, DoctorFinding>();
  for (const grant of grantList(policy)) {
    if (!isAnonymousGrant(grant) || !isReadGrant(grant)) {
      continue;
    }
    const resource = grant.permission.resource;
    const node = policy.resources.get(resource);
    if (node === undefined || node.publicFields !== undefined) {
      continue;
    }
    if (!findings.has(resource)) {
      findings.set(resource, {
        code: "PD169",
        severity: "warning",
        target: resource,
        message: `anonymous read grant '${grant.permission.key}' targets resource '${resource}', which does not declare publicFields`,
        fix: `declare publicFields: [...] on resource '${resource}' so anonymous reads go through ${resource}_public`,
      });
    }
  }
  return [...findings.values()];
}

/**
 * PD170: a field belonging to a resource's `fieldClasses` is named in
 * `publicFields` or in an anonymous grant's `fields`, leaking a classed field
 * to unauthenticated callers.
 */
export async function pd170(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const findings: DoctorFinding[] = [];
  for (const [resource, node] of policy.resources) {
    const classed = classedFieldsOf(node.fieldClasses);
    if (classed.size === 0) {
      continue;
    }
    for (const field of node.publicFields ?? []) {
      const className = classed.get(field);
      if (className !== undefined) {
        findings.push({
          code: "PD170",
          severity: "error",
          target: `${resource}.${field}`,
          message: `resource '${resource}' lists classed field '${field}' (class '${className}') in publicFields`,
          fix: `remove '${field}' from publicFields or from fieldClasses.${className}`,
        });
      }
    }
  }
  for (const grant of grantList(policy)) {
    if (grant.effect !== "allow" || !isAnonymousGrant(grant)) {
      continue;
    }
    const resource = grant.permission.resource;
    const classed = classedFieldsOf(
      policy.resources.get(resource)?.fieldClasses,
    );
    if (classed.size === 0) {
      continue;
    }
    for (const field of grant.fields ?? []) {
      const className = classed.get(field);
      if (className !== undefined) {
        findings.push({
          code: "PD170",
          severity: "error",
          target: `${resource}.${field}`,
          message: `anonymous grant '${grant.permission.key}' names classed field '${field}' (class '${className}') in fields`,
          fix: `remove '${field}' from the anonymous grant's fields`,
        });
      }
    }
  }
  return findings;
}
