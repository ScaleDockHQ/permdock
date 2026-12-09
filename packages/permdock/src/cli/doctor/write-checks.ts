import type { DoctorCheck } from "./doctor.ts";

import { pd064 } from "./assignments.ts";
import { pd160 } from "./field-writes.ts";

/** The checks for the triggers that guard client writes. */
export const WRITE_CHECKS: readonly DoctorCheck[] = [
  {
    code: "PD064",
    groups: ["rls", "assignments"],
    when: (config) => config.rls?.assignments !== undefined,
    run: pd064,
  },
  {
    code: "PD160",
    groups: ["rls", "fields"],
    when: (config) => config.rls?.fieldWrites === true,
    run: pd160,
  },
];
