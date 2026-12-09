import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";

import { grantList } from "../../core/policy.ts";
import { listPlans } from "../../core/vocabulary.ts";
import { policyOf } from "./inputs.ts";

/**
 * PD160: a `plan()` grantee names a plan the policy does not declare with
 * `definePlans`. `plan('<name>')` keeps working in process, but the RLS check
 * (`tenants_with_plan`) holds nothing for an undeclared name, so the grant
 * would never pass in the database.
 */
export async function pd160(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const declared = new Set(
    listPlans(policy.vocabulary.plans).map((plan) => plan.key),
  );
  const findings = new Map<string, DoctorFinding>();
  for (const grant of grantList(policy)) {
    // SAFETY: `to` is one grantee or a readonly list; Array.isArray does not narrow readonly arrays.
    const items = (
      Array.isArray(grant.to) ? grant.to : [grant.to]
    ) as readonly { readonly kind: string; readonly plan?: string }[];
    for (const item of items) {
      const name = item.plan;
      if (item.kind !== "plan" || name === undefined || declared.has(name)) {
        continue;
      }
      if (!findings.has(name)) {
        findings.set(name, {
          code: "PD160",
          severity: "info",
          target: name,
          message: `grant ${grant.permission.key} names plan '${name}' as a string, and the policy does not declare it with definePlans, so the RLS check holds nothing for it`,
          fix: `declare it: definePlans({ ${name}: {} }), add the result to definePolicy's vocabulary and pass the reference to plan()`,
        });
      }
    }
  }
  return [...findings.values()];
}
