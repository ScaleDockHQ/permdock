import type { Policy } from "../../core/policy-types.ts";
import type { RlsContacts } from "../sql/context.ts";
import type { RlsContactsOption } from "../types-rls.ts";

import { annotationsFor } from "../../core/permission-leaf.ts";
import { qualifySqlTable } from "../../core/sql.ts";
import { listPermissions } from "../../index.ts";

/** The `via` a contact's membership carries, as `contactMemberships` sets it. */
const CONTACT_VIA = "contact";

/**
 * What `rls.contacts` narrows: the membership kind contacts hold and the
 * permission keys no read-only hint covers, which a contact membership keeps
 * only through a role whose `for` lists the kind. `undefined` without the
 * option.
 */
export function contactPlan(
  policy: Policy,
  option: RlsContactsOption | undefined,
): RlsContacts | undefined {
  if (option === undefined) {
    return undefined;
  }
  const writeKeys = listPermissions(policy.permissions)
    .filter((leaf) => !annotationsFor(leaf).readOnlyHint)
    .map((leaf) => leaf.key)
    .toSorted();
  const roles = policy.roles
    .filter((binding) => binding.for?.includes(CONTACT_VIA) === true)
    .map((binding) => binding.name)
    .toSorted();
  return {
    via: option.via ?? CONTACT_VIA,
    writeKeys,
    roles: [...new Set(roles)],
    ...(option.table === undefined
      ? {}
      : {
          principals: {
            table: qualifySqlTable(option.table),
            user: option.user ?? "user_id",
          },
        }),
  };
}
