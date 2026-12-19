import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";

/**
 * PD163: a decider sets its own `chain`, which `rls.approvals.managers.chain`
 * now replaces. The per-decider `chain` keeps working, and each decider that
 * sets one walks a table of its own, so a second decider or a row helper can
 * disagree with it; the one `managers.chain` is walked by every helper and
 * every decider.
 */
export function pd163(input: DoctorInput): readonly DoctorFinding[] {
  const approvals = input.config.rls?.approvals;
  if (typeof approvals !== "object" || approvals.deciders === undefined) {
    return [];
  }
  return Object.entries(approvals.deciders).flatMap(([name, decider]) =>
    typeof decider === "object" &&
    decider !== null &&
    "chain" in decider &&
    decider.chain !== undefined
      ? [
          {
            code: "PD163",
            severity: "error" as const,
            target: `rls.approvals.deciders.${name}.chain`,
            message: `rls.approvals.deciders.${name}.chain was removed: move it to rls.approvals.managers.chain`,
            fix: `move it to rls.approvals.managers.chain ({ table, id, reportsTo, user, tenant, active, depth }) and remove it from the decider; ${name}'s depth stays on the decider`,
          },
        ]
      : [],
  );
}
