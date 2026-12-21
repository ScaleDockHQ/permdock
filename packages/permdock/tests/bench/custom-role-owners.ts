import { getPermDockSync } from "../../src/core/permdock.ts";
import {
  policy,
  sourceFor,
  tenantId,
  toolPermissions,
  userFor,
} from "./scale-matrix.ts";

// Only the custom role in tenant zero grants this tool to the subject there.
const tool = toolPermissions()[0];
if (tool === undefined) {
  throw new Error("Missing tool permission");
}
const roles = 5;
const custom = 4;
const calls = 200;

for (const memberships of [1, 12, 50, 75, 150]) {
  const instance = getPermDockSync(
    policy,
    userFor(memberships, roles, custom),
    { tenant: tenantId(0), customRoles: sourceFor(memberships, custom) },
  );
  const run = (): number => {
    const start = performance.now();
    for (let index = 0; index < calls; index += 1) {
      if (!instance.can(tool)) {
        throw new Error("Expected the custom role to grant tool0.invoke");
      }
    }
    return performance.now() - start;
  };
  run();
  const medianMs = Array.from({ length: 7 }, run).toSorted((a, b) => a - b)[3];
  process.stdout.write(
    `${JSON.stringify({ memberships, roles, custom, calls, medianMs })}\n`,
  );
}
