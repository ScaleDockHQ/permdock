import { z } from "zod";

import type { AssuranceGrantee } from "../../src/core/grantee.ts";
import type { Principal } from "../../src/index.ts";

import {
  allow,
  definePermissions,
  definePolicy,
  defineRoles,
  resource,
  role,
} from "../../src/index.ts";
import { supabaseMfa, supabasePasskey } from "../../src/supabase/index.ts";

/**
 * Members read invoices with any session, update them after an MFA step and
 * delete them only after a passkey sign-in in the last five minutes.
 */
const Invoice = z.object({ id: z.string(), organization_id: z.string() });

export const permissions = definePermissions({
  invoice: resource(Invoice, {
    id: "id",
    actions: ["read", "update", "delete"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
});

const roles = defineRoles({ member: { on: "organization" } });

export const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { organization: { key: "organization_id" } },
    subject: (user: Principal | null) => user,
    roles: [
      role(
        roles.member,
        [
          allow(permissions.invoice.read),
          allow(permissions.invoice.update, {
            to: [roles.member, supabaseMfa()],
          }),
          allow(permissions.invoice.delete, {
            to: [roles.member, supabasePasskey({ maxAge: 300 })],
          }),
        ],
        { on: "organization" },
      ),
    ],
  },
);

export function policyWith(update: AssuranceGrantee): typeof policy {
  return definePolicy(
    { permissions, roles },
    {
      scopes: { organization: { key: "organization_id" } },
      subject: (user: Principal | null) => user,
      roles: [
        role(
          roles.member,
          [
            allow(permissions.invoice.read),
            allow(permissions.invoice.update, { to: [roles.member, update] }),
          ],
          { on: "organization" },
        ),
      ],
    },
  );
}
