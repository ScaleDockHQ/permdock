import { defineConfig } from "better-supabase/config";
import { readFileSync } from "node:fs";
import { authorizationProvider } from "permdock/better-supabase";

/**
 * Contact, role and PermDock tables stay off the Data API: only the token hook
 * and the security definer helpers read them.
 */
const internal = [
  "contacts",
  "customers",
  "organization_features",
  "user_roles",
  "role_permissions",
  "permdock_authz_version",
  "roles",
  "custom_role_permissions",
  "custom_role_includes",
] as const;

export default defineConfig({
  gen: { file: "src/lib/supabase/generated.ts" },
  auth: {
    authorization: authorizationProvider({
      manifest: readFileSync(
        new URL("permdock.manifest.json", import.meta.url),
        "utf8",
      ),
      catalog: readFileSync(
        new URL("permissions.catalog.json", import.meta.url),
        "utf8",
      ),
      // `tables` needs the catalog; `sharedFunctions` needs `tables`.
      tables: true,
      widened: true,
      sharedFunctions: true,
    }),
  },
  database: {
    sql: { testsDir: "supabase/tests" },
    expose: {
      organizations: { anon: ["select"], authenticated: ["select"] },
      staff: ["select"],
      quotes: ["select"],
      organization_memberships: ["select"],
      datetime_preferences: ["select"],
      ...Object.fromEntries(internal.map((table) => [table, []])),
    },
  },
  blocks: [
    {
      block: "permissions",
      model: "provider",
      activeTenant: "claim",
      // Memberships are service-only tables here, so no client assigns a role.
      functions: { canAssign: "false" },
    },
    "updated-at",
    "audit",
    "pgtap",
    // The block runs over the app's table, which PermDock reads with blockMembershipSource.
    {
      block: "memberships",
      tables: { memberships: "public.organization_memberships" },
    },
    // Guest links to a quote: whoever may update quotes creates them.
    {
      block: "share-links",
      permissions: { create: "quotes.update", read: "quotes.read" },
    },
    // SCIM and auto-join assign these, highest first. The provider model
    // keeps the role list out of the permissions block.
    { block: "sso", options: { roleOrder: ["admin", "member"] } },
    "invitations",
    "entitlements",
    "impersonation",
    "organizations",
    {
      block: "sessions",
      options: {
        bootstrap: {
          app: { function: "public.sample_authz_version", permissions: false },
        },
      },
    },
    "api-keys",
    "settings",
    "usage",
    "teams",
    "relations",
    "approvals",
    "access-requests",
    "service-accounts",
    "security-events",
    "automations",
    "housekeeping",
    "seeds",
  ],
  tooling: {
    doctor: {
      // staff and quotes are read-only to clients: the API roles hold no write
      // privilege on them, so a missing insert, update or delete policy denies nothing extra.
      // BS243: the generated permdock.* helpers embed the compiled policy as a literal.
      // BS601: `@chat-adapter/catalog` 4.42 and `@workflow/world` 5.0 are transitive and
      // inside the release-age window of the ranges 0.53 asks for.
      // BS721, BS722, BS723: pg-topo 1.0.0-alpha.8 reads `"public"."roles"."id"%type` as a type
      // and takes overloads for one function: permitted_quotes_rows(text, uuid) and (text, uuid[])
      // for a duplicate, and permdock_is_approver's overloads, which call each other, for a cycle.
      // These are supabase/pg-toolbelt#609 and supabase/pg-toolbelt#610, fixed on
      // main after 1.0.0-alpha.8: remove the three codes once a pg-topo release has both.
      // BS705: supabase:check runs permdock doctor before this, at its own threshold.
      // BS428: pg_get_expr prints ::text on a text argument, and the doctor's call
      // pattern stops before the cast, so quote_overviews and role_permissions
      // look like they check no key. Both policies pass permitted_organization_ids_by_permission.
      // BS320: the sample does not install the sessions block's restrictive
      // session_active() policy. Table access is the PermDock policies.
      // BS408: the hook fills `features` from public.feature_claims.
      // BS411: canAssignFor is written only when every scope has a membership
      // source, and the team scope has none.
      // BS417: team_ids_of reads better_supabase.team_members. An empty
      // member_team_ids_of would make that function return no rows.
      // BS507: the sample has no outbox worker that builds an action registry.
      // BS647: the quote overview cache is in-process; the sample runs one instance.
      ignore: [
        "BS107",
        "BS243",
        "BS320",
        "BS408",
        "BS411",
        "BS417",
        "BS428",
        "BS507",
        "BS601",
        "BS647",
        "BS705",
        "BS721",
        "BS722",
        "BS723",
      ],
    },
  },
});
