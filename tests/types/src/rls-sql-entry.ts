import type { GeneratedRlsSql as FromCli } from "permdock/cli";
import type {
  GeneratedGrantKey,
  GeneratedRlsSql,
  GenerateRlsSqlOptions,
} from "permdock/cli/rls-sql";

import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "permdock";
import { generateRlsSql as fromCli } from "permdock/cli";
import { generateRlsSql } from "permdock/cli/rls-sql";

const permissions = definePermissions({
  note: resource({ actions: ["read"] }),
});
const policy = definePolicy(permissions, {
  roles: [role("reader", [allow(permissions.note.read)])],
  subject: () => null,
});

const options: GenerateRlsSqlOptions = {
  dialect: "supabase",
  helpersOnly: true,
};
export const generated: GeneratedRlsSql = generateRlsSql(policy, options);
// `permdock/cli` keeps re-exporting the same function and types.
export const same: typeof generateRlsSql = fromCli;
export const sameResult: FromCli = fromCli(policy, options);
export const keys: readonly GeneratedGrantKey[] = generated.ok
  ? generated.grantKeys
  : [];
