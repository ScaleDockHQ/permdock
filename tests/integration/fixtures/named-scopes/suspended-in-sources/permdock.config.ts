import type { SupabaseSuspension } from "permdock/supabase";

import { junctionMembershipSource } from "permdock/supabase";

import { memberships } from "../keep/permdock.config.ts";

/**
 * Organization B is suspended without `keep`, and both sources declare the
 * suspension themselves, as an app that shares one suspension object does.
 * Staff rows carry `disabled_at`, so a disabled membership is told apart from a
 * missing one.
 */
const suspension: SupabaseSuspension = {
  users: { table: "profiles", id: "id", disabledAt: "disabled_at" },
  scopes: {
    organization: {
      table: "organization",
      id: "id",
      disabledAt: "disabled_at",
    },
  },
};

export default {
  permissions: "../policy.ts",
  policy: "../policy.ts",
  rls: {
    dialect: "supabase",
    scopeTypes: { tenant: "text" },
    authorize: "jwt",
    actions: { accept: "none", disable: "none", pay: "none" },
    suspension,
    memberships,
  },
  supabase: {
    hook: {
      memberships: [
        junctionMembershipSource({
          table: "organization_users",
          scope: "organization",
          id: "organization_id",
          roles: "role",
          via: "staff",
          disabledAt: "disabled_at",
          suspension,
        }),
        junctionMembershipSource({
          table: "customer_contacts",
          scope: "customer",
          id: "customer_id",
          within: { organization: "organization_id" },
          roles: "role",
          via: "contact",
          expiresAt: "expires_at",
          suspension,
        }),
      ],
    },
  },
};
