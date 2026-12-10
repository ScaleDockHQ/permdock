import type { DoctorCheck } from "./doctor.ts";

import { pd064 } from "./assignments.ts";
import { pd161, pd166 } from "./field-writes.ts";

/** The checks for the triggers that guard client writes. */
export const WRITE_CHECKS: readonly DoctorCheck[] = [
  {
    code: "PD064",
    groups: ["rls", "assignments"],
    when: (config) => config.rls?.assignments !== undefined,
    run: pd064,
  },
  {
    code: "PD161",
    groups: ["rls", "fields"],
    when: (config) => config.rls?.fieldWrites === true,
    run: pd161,
  },
  {
    code: "PD166",
    groups: ["rls", "fields"],
    when: (config) => config.rls?.fieldWrites === true,
    run: pd166,
  },
];
