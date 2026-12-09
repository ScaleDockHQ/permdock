import type { Policy } from "../../core/policy-types.ts";
import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";

import { annotationsFor } from "../../core/permission-leaf.ts";
import { policyOf } from "./inputs.ts";

/**
 * The scoped roles a contact can hold that write and carry no `for`: in process
 * a contact never uses their writes, and with `rls.contacts` the helpers drop
 * them, so the role says nothing about who it is for. Only consulted when the
 * app has contacts: `rls.contacts` is set or a role lists `contact` in `for`.
 */
export function contactRoleFindings(
  policy: Policy,
  contactsConfigured: boolean,
): readonly DoctorFinding[] {
  const hasContacts =
    contactsConfigured ||
    policy.roles.some((binding) => binding.for?.includes("contact") === true);
  if (!hasContacts) {
    return [];
  }
  return policy.roles.flatMap((binding): DoctorFinding[] => {
    if (binding.on === undefined || binding.for !== undefined) {
      return [];
    }
    const writes = binding.grants
      .filter(
        (grant) =>
          grant.effect === "allow" &&
          !annotationsFor(grant.permission).readOnlyHint,
      )
      .map((grant) => grant.permission.key)
      .toSorted();
    return writes.length === 0
      ? []
      : [
          {
            code: "PD160",
            severity: "warning",
            message: `role ${binding.name} is held on a scope contacts hold and grants ${[...new Set(writes)].join(", ")} without a for, so a contact never gets these writes: they are dropped in process and, with rls.contacts, in the database`,
            fix: `add for: ['staff'] if only members hold ${binding.name}, or for: ['contact'] if contacts may write through it`,
          },
        ];
  });
}

/** PD160: a scoped role with write grants and no `for`, in an app with contacts. */
export async function pd160(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  if (input.config.policy === undefined) {
    return [];
  }
  const policy = await policyOf(input);
  return policy === undefined
    ? []
    : contactRoleFindings(policy, input.config.rls?.contacts !== undefined);
}
