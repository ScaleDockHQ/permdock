import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";

import { grantList } from "../../core/policy.ts";
import { policyOf } from "./inputs.ts";

/**
 * PD171: lists every grant that declares `exempt: [...]` against a code-defined
 * `approvalPolicies` entry, so reviewers can audit every unattended exemption.
 */
export async function pd171(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const findings: DoctorFinding[] = [];
  for (const grant of grantList(policy)) {
    if (grant.exempt === undefined || grant.exempt.length === 0) {
      continue;
    }
    const target = grant.name ?? grant.permission.key;
    findings.push({
      code: "PD171",
      severity: "info",
      target,
      message: `grant '${grant.permission.key}'${grant.role === null ? "" : ` on role '${grant.role}'`} is exempt from code approval policy ${grant.exempt.map((name) => `'${name}'`).join(", ")}`,
      fix: "review that unattended execution is intended; remove exempt to enforce the approval policy",
    });
  }
  return findings;
}
