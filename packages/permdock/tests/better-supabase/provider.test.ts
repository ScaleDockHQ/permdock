import { resolvePersonas } from "better-supabase/config";
import { moduleIdType } from "better-supabase/sql";
import { testAuthorizationProvider } from "better-supabase/testing";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, expectTypeOf, it } from "vitest";

import type { SupabaseHookManifest } from "../../src/supabase/manifest.ts";

import { authorizationProvider } from "../../src/better-supabase/index.ts";
import { run } from "../../src/cli/core/run.ts";
import { supabaseHookManifest } from "../../src/cli/supabase-hook/supabase-hook.ts";
import { anyOf, holder, manager, user } from "../../src/core/approvers.ts";
import { PermDockValidationError } from "../../src/core/validation-error.ts";
import {
  definePermissions,
  resource as permissionResource,
} from "../../src/index.ts";
import {
  junctionMembershipSource,
  parseSupabaseManifest,
} from "../../src/supabase/index.ts";
import { supabaseHookManifestFixture } from "../../src/testing/supabase-fixtures.ts";
import { defined } from "../support/defined.ts";

const read = (path: string): unknown =>
  JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const EXAMPLE = "../../../../apps/examples/next-better-supabase/";
const exampleManifest = read(`${EXAMPLE}permdock.manifest.json`);
const exampleCatalog = read(`${EXAMPLE}permissions.catalog.json`);
const emptyCatalog = {
  $schema: "https://permdock.com/schemas/catalog-v2.json",
  version: 2,
  generatedAt: "2026-01-01T00:00:00Z",
  generator: "test",
  resources: {},
  permissions: [],
};

const withRls = (
  rls: Partial<SupabaseHookManifest["rls"]>,
): SupabaseHookManifest => ({
  ...supabaseHookManifestFixture,
  rls: { ...supabaseHookManifestFixture.rls, ...rls },
});

describe(authorizationProvider, () => {
  it("passes better-supabase's conformance kit for the fixture", async () => {
    const provider = authorizationProvider({
      manifest: supabaseHookManifestFixture,
      catalog: emptyCatalog,
    });
    await expect(testAuthorizationProvider(provider)).resolves.toBeDefined();
    expect(provider).toMatchObject({
      apiVersion: 1,
      name: "PermDock",
      scopes: [{ name: "tenant", idType: "uuid" }],
      tenantScope: "tenant",
      functions: {
        idsWith: "permdock.permitted_{scope}_ids_by_permission({permission})",
        isPlatform: "permdock.permdock_has_permission({permission})",
        memberIds: "permdock.member_{scope}_ids()",
        memberIdsFor: "permdock.member_{scope}_ids_for({user})",
      },
      memberships: [
        {
          table: "public.memberships",
          userColumn: "user_id",
          scope: { column: "scope" },
          idColumn: "scope_id",
        },
      ],
      decidingColumns: supabaseHookManifestFixture.decidingColumns,
    });
    expect(provider.functions.idsWithFor).toBeUndefined();
    expect(provider.functions.canAssign).toBeUndefined();
    expect(provider.permissions).toStrictEqual([]);
    expect(provider.problems).toBeUndefined();
    expect(Object.isFrozen(provider.functions)).toBe(true);
  });

  it("asks for the catalog so better-supabase can check module keys", () => {
    const provider = authorizationProvider({
      manifest: supabaseHookManifestFixture,
    });
    expect(provider.problems).toStrictEqual([
      expect.stringContaining("Pass `catalog`"),
    ]);
  });

  it("lists every helper with its argument types and calling role", () => {
    const provider = authorizationProvider({
      manifest: supabaseHookManifestFixture,
    });
    expect(provider.requires).toStrictEqual([
      {
        function: "permdock.permitted_tenant_ids_by_permission",
        args: "text",
        role: "authenticated",
      },
      {
        function: "permdock.permdock_has_permission",
        args: "text",
        role: "authenticated",
      },
      { function: "permdock.member_tenant_ids", role: "authenticated" },
      {
        function: "permdock.member_tenant_ids_for",
        args: "uuid",
        role: "supabase_auth_admin",
      },
      { function: "permdock.permdock_actor_may_write", role: "authenticated" },
      {
        function: "better_supabase.support_session_live",
        role: "authenticated",
      },
      {
        function: "permdock.reachable_tenant_ids_by_permission",
        args: "text",
        role: "authenticated",
      },
      { function: "permdock.permdock_subject", role: "authenticated" },
      {
        function: "permdock.permdock_subject",
        args: "text",
        role: "authenticated",
      },
      {
        function: "permdock.permdock_bootstrap_permissions",
        args: "text",
        role: "authenticated",
      },
      {
        function: "permdock.authz_version_for",
        args: "uuid",
        role: "postgres",
      },
      {
        function: "permdock.permdock_bump_authz_version_for",
        args: "uuid[]",
        role: "postgres",
      },
    ]);
  });

  it("fills idsReaching from the reachable helper at the root scope", () => {
    const provider = authorizationProvider({
      manifest: supabaseHookManifestFixture,
      catalog: emptyCatalog,
    });
    expect(provider.functions.idsReaching).toBe(
      "permdock.reachable_tenant_ids_by_permission({permission})",
    );
    const older = authorizationProvider({
      manifest: withRls({
        helpers: supabaseHookManifestFixture.rls.helpers.filter(
          (helper) => helper.name !== "reachable_tenant_ids_by_permission",
        ),
      }),
      catalog: emptyCatalog,
    });
    expect(older.functions).not.toHaveProperty("idsReaching");
  });

  it("fills subjectForTenant, bootstrapPermissions and canIn at the root scope", () => {
    const provider = authorizationProvider({
      manifest: supabaseHookManifestFixture,
      catalog: emptyCatalog,
    });
    expect(provider.functions).toMatchObject({
      subject: "permdock.permdock_subject",
      subjectForTenant: "permdock.permdock_subject(({tenant})::text)",
      bootstrapPermissions:
        "permdock.permdock_bootstrap_permissions(({tenant})::text)",
      canIn:
        "{tenant} = any(array(select permdock.permitted_tenant_ids_by_permission({permission})))",
    });
    const off = authorizationProvider({
      manifest: supabaseHookManifestFixture,
      catalog: emptyCatalog,
      subject: false,
    });
    expect(off.functions).not.toHaveProperty("subject");
    expect(off.functions).not.toHaveProperty("subjectForTenant");
    expect(off.functions.bootstrapPermissions).toBeDefined();
    const older = authorizationProvider({
      manifest: withRls({
        helpers: supabaseHookManifestFixture.rls.helpers.filter(
          (helper) => helper.args !== "p_tenant text",
        ),
      }),
      catalog: emptyCatalog,
    });
    expect(older.functions.subject).toBe("permdock.permdock_subject");
    expect(older.functions).not.toHaveProperty("subjectForTenant");
    expect(older.functions).not.toHaveProperty("bootstrapPermissions");
  });

  it("writes subject as schema.function, the bare name better-supabase calls with ()", () => {
    const { functions } = authorizationProvider({
      manifest: supabaseHookManifestFixture,
      catalog: emptyCatalog,
    });
    expect(functions.subject).toMatch(/^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$/u);
    expect(`${functions.subject}()`).toBe("permdock.permdock_subject()");
  });

  it("leaves the one-tenant readers out below the root scope", () => {
    const provider = authorizationProvider({
      manifest: withRls({
        scopes: [
          { name: "tenant", type: "uuid" },
          { name: "team", type: "uuid", within: "tenant" },
        ],
        helpers: [
          ...supabaseHookManifestFixture.rls.helpers,
          {
            name: "permitted_team_ids",
            args: "p_grant text",
            returns: "setof uuid",
            execute: ["authenticated"],
          },
        ],
      }),
      catalog: emptyCatalog,
      scope: "team",
    });
    expect(provider.functions).not.toHaveProperty("subjectForTenant");
    expect(provider.functions).not.toHaveProperty("bootstrapPermissions");
    expect(provider.functions).not.toHaveProperty("idsReaching");
    expect(provider.functions.canIn).toBe(
      "{tenant} = any(array(select permdock.permitted_team_ids_by_permission({permission})))",
    );
  });

  it("carries a permission's levels from the catalog", () => {
    const provider = authorizationProvider({
      manifest: supabaseHookManifestFixture,
      catalog: {
        ...emptyCatalog,
        resources: { file: { id: "id", schema: null } },
        permissions: [
          {
            key: "file.read",
            scope: "file:read",
            resource: "file",
            action: "read",
            arity: "instance",
            meta: {},
            usages: [],
            rowConditions: false,
            levels: ["own", "team"],
          },
          {
            key: "file.update",
            scope: "file:update",
            resource: "file",
            action: "update",
            arity: "instance",
            meta: {},
            usages: [],
            rowConditions: false,
          },
        ],
      },
    });
    expect(provider.permissions).toStrictEqual([
      { key: "file.read", sqlComplete: true, levels: ["own", "team"] },
      { key: "file.update", sqlComplete: true },
    ]);
  });

  it("reads a manifest without a token hook", () => {
    const {
      hook: _hook,
      budget: _budget,
      claims: _claims,
      authzVersion: _authzVersion,
      memberships: _memberships,
      ...hookless
    } = supabaseHookManifestFixture;
    const provider = authorizationProvider({ manifest: hookless });
    expect(provider.tokenHook).toBeUndefined();
    expect(provider.scopes).toStrictEqual(
      authorizationProvider({ manifest: supabaseHookManifestFixture }).scopes,
    );
  });

  it("describes the token hook from the manifest's claims", () => {
    const { tokenHook } = authorizationProvider({
      manifest: supabaseHookManifestFixture,
    });
    expect(tokenHook).toStrictEqual({
      function: "permdock.custom_access_token_hook",
      tenantClaim: "tenant_id",
      ownedClaims: [
        "user_role",
        "roles",
        "memberships",
        "memberships_truncated",
        "tenant_id",
        "authz_ver",
      ],
      truncatedClaim: "memberships_truncated",
      registeredClaims: [
        { name: "features", function: "public.feature_claims" },
      ],
      budget: {
        claims: ["roles", "memberships", "authz_ver"],
        bytes: 384,
        truncatedClaim: "memberships_truncated",
      },
      markers: { hook: "-- permdock:hook v1", grants: "-- permdock:grants v1" },
      grantsCommand:
        "permdock generate && supabase db schema declarative sync -f permdock_hook",
    });
  });

  it("names no truncated marker when the hook writes none", () => {
    const { tokenHook } = authorizationProvider({
      manifest: {
        ...supabaseHookManifestFixture,
        claims: supabaseHookManifestFixture.claims.filter(
          (claim) => claim.name !== "memberships_truncated",
        ),
      },
    });
    expect(tokenHook).not.toHaveProperty("truncatedClaim");
    expect(tokenHook?.budget).not.toHaveProperty("truncatedClaim");
  });

  it("names the grants command of the manifest's schema workflow", () => {
    const command = (schemas: "pg-delta" | "migra" | "migrations") =>
      authorizationProvider({
        manifest: {
          ...supabaseHookManifestFixture,
          hook: { ...supabaseHookManifestFixture.hook, schemas },
        },
      }).tokenHook?.grantsCommand;
    expect(command("pg-delta")).toBe(
      "permdock generate && supabase db schema declarative sync -f permdock_hook",
    );
    expect(command("migra")).toBe(
      "permdock generate with grantsOut: 'supabase/migrations/<timestamp>_permdock_hook_grants.sql' on the plugin that writes the hook",
    );
    expect(command("migrations")).toBe(
      "permdock generate with the hook's out set to 'supabase/migrations/<timestamp>_permdock_hook.sql'",
    );
  });

  it("names a generate command that runs where rls.split writes the hook", async () => {
    const grants = authorizationProvider({ manifest: exampleManifest })
      .tokenHook?.grantsCommand;
    const [generate = ""] = (grants ?? "").split(" && ");
    const argv = generate.split(" ").slice(1);
    expect(argv[0]).toBe("generate");
    const result = await run([...argv, "--check", "--no-cache"], {
      cwd: fileURLToPath(new URL(EXAMPLE, import.meta.url)),
    });
    expect(result.code).toBe(0);
  });

  it("reads the example's database-mode manifest and catalog", async () => {
    const provider = authorizationProvider({
      manifest: JSON.stringify(exampleManifest),
      catalog: exampleCatalog,
    });
    await expect(testAuthorizationProvider(provider)).resolves.toBeDefined();
    expect(provider.tenantScope).toBe("organization");
    expect(provider.scopes).toStrictEqual([
      { name: "organization", idType: "uuid" },
      { name: "team", idType: "uuid", parent: "organization" },
      { name: "customer", idType: "uuid", parent: "organization" },
    ]);
    expect(provider.functions).toMatchObject({
      idsWithFor:
        "permdock.permitted_{scope}_ids_by_permission_for({user}, {permission})",
      isPlatformFor:
        "permdock.permdock_has_permission_for({user}, {permission})",
    });
    expect(provider.requires).toContainEqual({
      function: "permdock.permitted_customer_ids_by_permission_for",
      args: "uuid, text",
      role: "postgres",
    });
    expect(provider.requires).toContainEqual({
      function: "permdock.member_organization_ids_for",
      args: "uuid",
      role: "supabase_auth_admin",
    });
    expect(provider.requires).toContainEqual({
      function: "permdock.member_team_ids_for",
      args: "uuid, text",
      role: "supabase_auth_admin",
    });
    expect(provider.requires).toContainEqual({
      function: "permdock.permitted_team_ids_by_permission",
      args: "text",
      role: "authenticated",
    });
    expect(provider.permissions).toContainEqual({
      key: "quotes.read",
      sqlComplete: true,
      scopes: ["customer", "organization"],
    });
  });

  it("fills holdersOf and actorMayWrite from the example's helpers", () => {
    const provider = authorizationProvider({
      manifest: exampleManifest,
      catalog: exampleCatalog,
    });
    expect(provider.functions).toMatchObject({
      holdersOf:
        "permdock.permitted_organization_users({permission}, {tenant})",
      actorMayWrite:
        "permdock.permdock_actor_may_write() and (select better_supabase.support_session_live())",
    });
    expect(provider.requires).toContainEqual({
      function: "permdock.permitted_organization_users",
      args: "text, uuid",
      role: "postgres",
    });
    expect(provider.requires).toContainEqual({
      function: "permdock.permdock_actor_may_write",
      role: "authenticated",
    });
    expect(provider.requires).not.toContainEqual(
      expect.objectContaining({
        function: "permdock.permitted_customer_users",
      }),
    );
  });

  it("leaves the live support session check to PermDock's function with rls.supportSessions", () => {
    const provider = authorizationProvider({
      manifest: {
        ...supabaseHookManifestFixture,
        rls: {
          ...supabaseHookManifestFixture.rls,
          supportSessions: "better-supabase",
        },
      },
      catalog: emptyCatalog,
    });
    expect(provider.functions.actorMayWrite).toBe(
      "permdock.permdock_actor_may_write()",
    );
  });

  it("leaves holdersOf and actorMayWrite unset without their helpers", () => {
    const { rls } = supabaseHookManifestFixture;
    const provider = authorizationProvider({
      manifest: {
        ...supabaseHookManifestFixture,
        rls: {
          ...rls,
          helpers: rls.helpers.filter(
            ({ name }) => name !== "permdock_actor_may_write",
          ),
        },
      },
      catalog: emptyCatalog,
    });
    expect(provider.functions).not.toHaveProperty("holdersOf");
    expect(provider.functions).not.toHaveProperty("actorMayWrite");
    expect(provider.functions).not.toHaveProperty("teamIdsOf");
    expect(provider).not.toHaveProperty("problems");
  });

  describe("activeTenant", () => {
    const hooked = (
      activeFrom: SupabaseHookManifest["hook"]["activeFrom"],
    ): SupabaseHookManifest => ({
      ...supabaseHookManifestFixture,
      hook: { ...supabaseHookManifestFixture.hook, activeFrom },
    });

    it("reports a hook that reads another place than better-supabase writes", () => {
      const provider = authorizationProvider({
        manifest: hooked({ appMetadata: "active_tenant" }),
        catalog: emptyCatalog,
        activeTenant: "claim",
      });
      expect(provider.problems).toStrictEqual([
        `blocks.permissions.activeTenant is "claim", so better-supabase's switch_organization writes app_metadata.${supabaseHookManifestFixture.tenantClaim}, but PermDock's token hook reads the active tenant from app_metadata.active_tenant. Set supabase.hook.activeFrom: "app_metadata.${supabaseHookManifestFixture.tenantClaim}" and run permdock generate, or set supabase.hook.activeTenant: "request" when the request resolves the tenant.`,
      ]);
    });

    it("reports nothing when they agree or for the resolver", () => {
      const claim = supabaseHookManifestFixture.tenantClaim;
      for (const provider of [
        authorizationProvider({
          manifest: hooked({ appMetadata: claim }),
          catalog: emptyCatalog,
          activeTenant: "claim",
        }),
        authorizationProvider({
          manifest: hooked({ appMetadata: "active_tenant" }),
          catalog: emptyCatalog,
          activeTenant: "resolver",
        }),
        authorizationProvider({
          manifest: hooked({
            table: "public.profiles",
            column: "active_org",
            id: "id",
          }),
          catalog: emptyCatalog,
          activeTenant: { profileColumn: "profiles.active_org" },
        }),
      ]) {
        expect(provider.problems).toBeUndefined();
      }
    });

    it("names the hook's source as tokenHook.activeOrganizationFrom for doctor BS409", () => {
      const claim = supabaseHookManifestFixture.tenantClaim;
      const from = (
        activeFrom: SupabaseHookManifest["hook"]["activeFrom"],
        activeTenant?: "resolver",
      ) =>
        authorizationProvider({
          manifest: hooked(activeFrom),
          catalog: emptyCatalog,
          ...(activeTenant === undefined ? {} : { activeTenant }),
        }).tokenHook?.activeOrganizationFrom;
      expect(from({ appMetadata: claim })).toBe("claim");
      expect(
        from({ table: "profiles", column: "active_org", id: "id" }),
      ).toStrictEqual({ profileColumn: "public.profiles.active_org" });
      expect(
        from({ table: "app.users", column: "org", id: "user_id" }),
      ).toStrictEqual({ profileColumn: "app.users.org", key: "user_id" });
      expect(from({ appMetadata: "active_tenant" })).toBeUndefined();
      expect(from({ appMetadata: claim }, "resolver")).toBeUndefined();
    });

    it("states activeOrganizationFrom: 'resolver' for a hook with activeTenant: 'request'", () => {
      const provider = authorizationProvider({
        manifest: {
          ...supabaseHookManifestFixture,
          hook: {
            ...supabaseHookManifestFixture.hook,
            activeFrom: { appMetadata: "active_tenant" },
            activeTenant: "request",
          },
        },
        catalog: emptyCatalog,
        activeTenant: "claim",
      });
      expect(provider.tokenHook?.activeOrganizationFrom).toBe("resolver");
      expect(provider.problems).toBeUndefined();
    });
  });

  describe("teamIdsOf", () => {
    const teamManifest = (name: string, listed: boolean) =>
      withRls({
        scopes: [
          { name: "tenant", type: "uuid" },
          { name, type: "uuid", within: "tenant" },
        ],
        helpers: [
          ...supabaseHookManifestFixture.rls.helpers,
          ...(listed
            ? [
                {
                  name: `member_${name}_ids_of`,
                  args: "p_user uuid",
                  returns: "setof uuid",
                  execute: ["authenticated"],
                },
              ]
            : []),
        ],
      });

    it.each(["team", "teams"])(
      "calls member_%s_ids_of({user}) for a team scope",
      (name) => {
        const provider = authorizationProvider({
          manifest: teamManifest(name, true),
          catalog: emptyCatalog,
        });
        expect(provider.functions.teamIdsOf).toBe(
          `permdock.member_${name}_ids_of({user})`,
        );
        expect(provider.requires).toContainEqual({
          function: `permdock.member_${name}_ids_of`,
          args: "uuid",
          role: "authenticated",
        });
      },
    );

    it("calls the hook's member_team_ids_of without a team scope", () => {
      const provider = authorizationProvider({
        manifest: teamManifest("squad", false),
        catalog: emptyCatalog,
      });
      expect(provider.functions).not.toHaveProperty("teamIdsOf");
      const hooked = authorizationProvider({
        manifest: withRls({
          helpers: [
            ...supabaseHookManifestFixture.rls.helpers,
            {
              name: "member_team_ids_of",
              args: "p_user uuid",
              returns: "setof uuid",
              execute: ["authenticated"],
            },
          ],
        }),
        catalog: emptyCatalog,
      });
      expect(hooked.functions.teamIdsOf).toBe(
        "permdock.member_team_ids_of({user})",
      );
    });

    it("stays unset without the helper or a team scope", () => {
      expect(
        authorizationProvider({
          manifest: teamManifest("team", false),
          catalog: emptyCatalog,
        }).functions,
      ).not.toHaveProperty("teamIdsOf");
      expect(
        authorizationProvider({
          manifest: teamManifest("squad", true),
          catalog: emptyCatalog,
        }).functions,
      ).not.toHaveProperty("teamIdsOf");
    });

    it("passes better-supabase's conformance kit", async () => {
      await expect(
        testAuthorizationProvider(
          authorizationProvider({
            manifest: teamManifest("team", true),
            catalog: emptyCatalog,
          }),
        ),
      ).resolves.toBeDefined();
    });
  });

  it("marks a key with row conditions as not complete in SQL", () => {
    // SAFETY: the example catalog is a valid catalog document.
    const catalog = structuredClone(exampleCatalog) as {
      permissions: { key: string; rowConditions: boolean }[];
    };
    defined(catalog.permissions[0]).rowConditions = true;
    const provider = authorizationProvider({
      manifest: exampleManifest,
      catalog,
    });
    expect(provider.permissions?.[0]).toMatchObject({
      key: defined(catalog.permissions[0]).key,
      sqlComplete: false,
    });
  });

  it("takes a scope option and refuses one the manifest lacks", () => {
    expect(
      authorizationProvider({ manifest: exampleManifest, scope: "customer" })
        .tenantScope,
    ).toBe("customer");
    expect(() =>
      authorizationProvider({ manifest: exampleManifest, scope: "site" }),
    ).toThrow(/scope "site" is not in the manifest's rls.scopes/u);
  });

  it("refuses a manifest without a single root scope", () => {
    const manifest = withRls({
      scopes: [
        { name: "a", type: "uuid" },
        { name: "b", type: "uuid" },
      ],
    });
    expect(() => authorizationProvider({ manifest })).toThrow(
      /2 root scopes \(a, b\)/u,
    );
    expect(() =>
      authorizationProvider({ manifest: withRls({ scopes: [] }) }),
    ).toThrow(/0 root scopes \(none\)/u);
  });

  it("refuses an invalid manifest or catalog", () => {
    expect(() => authorizationProvider({ manifest: { version: 2 } })).toThrow(
      PermDockValidationError,
    );
    expect(() =>
      authorizationProvider({
        manifest: supabaseHookManifestFixture,
        catalog: { version: 2 },
      }),
    ).toThrow(PermDockValidationError);
  });

  it("reports missing helpers and user references, and skips other scopes", () => {
    const provider = authorizationProvider({
      catalog: emptyCatalog,
      manifest: withRls({
        schema: "AuthZ",
        helpers: [],
        memberships: [
          {
            table: "public.links",
            user: {
              column: "person_id",
              through: { table: "public.people", id: "id", column: "user_id" },
            },
            scope: { value: "tenant" },
            id: { column: "tenant_id" },
            role: { column: "role" },
            columns: ["person_id"],
          },
          {
            table: "public.multi",
            user: { column: "user_id" },
            scope: { value: ["tenant", "other"] },
            id: { column: "tenant_id" },
            role: { column: "role" },
            columns: ["user_id"],
          },
          {
            table: "public.other",
            user: { column: "user_id" },
            scope: { value: "other" },
            id: { column: "other_id" },
            role: { column: "role" },
            columns: ["user_id"],
          },
        ],
      }),
    });
    expect(provider.functions.idsWith).toBe(
      '"AuthZ".permitted_{scope}_ids_by_permission({permission})',
    );
    expect(provider.functions.memberIds).toBeUndefined();
    expect(provider.memberships).toBeUndefined();
    expect(provider.problems).toStrictEqual([
      expect.stringContaining("has no AuthZ.permitted_tenant_ids"),
      expect.stringContaining("has no AuthZ.permdock_has"),
      expect.stringContaining("reads its user id through public.people"),
    ]);
  });

  it("names the own-subject helper and the disabled-at column", () => {
    const provider = authorizationProvider({
      subject: true,
      manifest: withRls({
        memberships: [
          {
            table: "public.memberships",
            user: { column: "user_id" },
            scope: { value: "tenant" },
            id: { column: "tenant_id" },
            role: { column: "role_id" },
            disabledAt: { column: "disabled_at" },
            columns: ["user_id", "role_id"],
          },
        ],
      }),
    });
    expect(provider.functions).toMatchObject({
      subject: "permdock.permdock_subject",
    });
    expect(provider.memberships?.[0]).toMatchObject({
      disabledAt: "disabled_at",
    });
  });

  describe("platformRoles and personas", () => {
    const platform = (
      role: NonNullable<SupabaseHookManifest["rls"]["roles"]>["role"],
    ) =>
      withRls({
        roles: {
          table: "public.platform_roles",
          user: { column: "user_id" },
          role,
        },
      });

    it("fills platformRoles from rls.roles unless turned off", () => {
      const manifest = platform({
        column: "role",
        through: { table: "public.roles", id: "id", column: "key" },
      });
      expect(
        authorizationProvider({ manifest, platformRoles: false }),
      ).not.toHaveProperty("platformRoles");
      const provider = authorizationProvider({ manifest });
      expect(provider.platformRoles).toStrictEqual({
        table: "public.platform_roles",
        user: "user_id",
        role: "role",
        through: { table: "public.roles", id: "id", column: "key" },
      });
    });

    it("leaves platformRoles out for a role list, and carries personas", () => {
      const persona = {
        name: "editor",
        setup: "select 1",
        permissions: ["post.update"],
      };
      const provider = authorizationProvider({
        manifest: platform({ value: ["admin"] }),
        platformRoles: true,
        personas: [persona],
      });
      expect(provider).not.toHaveProperty("platformRoles");
      expect(Reflect.get(provider, "personas")).toStrictEqual([persona]);
    });
  });

  it("maps role sources, suspension rows and assignment helpers", () => {
    const helper = (name: string, args: string) => ({
      name,
      args,
      returns: "boolean",
      execute: ["authenticated"],
    });
    const provider = authorizationProvider({
      manifest: withRls({
        helpers: [
          ...supabaseHookManifestFixture.rls.helpers,
          helper("permdock_can_assign", "p_role text, p_scope_id text"),
          {
            ...helper(
              "permdock_can_assign_for",
              "p_user uuid, p_role text, p_scope_id text",
            ),
            execute: [],
          },
        ],
        memberships: [
          {
            table: "public.memberships",
            user: { column: "user_id" },
            scope: { value: "tenant" },
            id: { column: "tenant_id" },
            role: {
              column: "role_id",
              through: { table: "public.roles", id: "id", column: "key" },
            },
            columns: ["user_id", "role_id"],
          },
        ],
        suspension: {
          users: {
            table: "public.profiles",
            id: "id",
            disabledAt: "disabled_at",
          },
          scopes: {
            tenant: {
              table: "public.tenants",
              id: "id",
              status: "status",
              active: ["active"],
              keep: ["billing.read"],
            },
          },
        },
      }),
    });
    expect(provider.functions).toMatchObject({
      canAssign: "permdock.permdock_can_assign({role}, {tenant}::text)",
      canAssignFor:
        "permdock.permdock_can_assign_for({user}, {role}, {tenant}::text)",
    });
    expect(provider.requires).toContainEqual({
      function: "permdock.permdock_can_assign_for",
      args: "uuid, text, text",
      role: "postgres",
    });
    expect(provider.roleSources).toStrictEqual([
      {
        table: "public.memberships",
        role: {
          column: "role_id",
          through: { table: "public.roles", id: "id", column: "key" },
        },
      },
    ]);
    expect(provider.suspension).toStrictEqual({
      user: { table: "public.profiles", id: "id", disabledAt: "disabled_at" },
      userKey: "id",
      tenant: {
        table: "public.tenants",
        id: "id",
        status: "status",
        active: ["active"],
      },
    });
  });

  it("derives a role-source where, personas and approval-set templates", () => {
    const provider = authorizationProvider({
      manifest: {
        ...withRls({
          customRoleTenant: "tenant_id",
          helpers: [
            ...supabaseHookManifestFixture.rls.helpers,
            {
              name: "permdock_approver_for_ids",
              args: "",
              returns: "setof uuid",
              execute: ["authenticated"],
            },
            {
              name: "permdock_managed_user_ids",
              args: "p_tenant text",
              returns: "setof uuid",
              execute: ["authenticated"],
            },
          ],
          memberships: [
            {
              table: "public.memberships",
              user: { column: "user_id" },
              scope: { value: "tenant" },
              id: { column: "tenant_id" },
              role: {
                column: "role_id",
                through: { table: "public.roles", id: "id", column: "key" },
              },
              columns: ["user_id", "role_id"],
            },
          ],
        }),
        fixtureRoles: ["owner", "platform"],
      },
      catalog: {
        ...emptyCatalog,
        resources: { post: { id: "id", schema: null } },
        permissions: [
          {
            key: "post.read",
            scope: "post:read",
            resource: "post",
            action: "read",
            arity: "instance",
            meta: {},
            usages: [],
            rowConditions: false,
          },
        ],
        roles: [{ key: "owner", on: "tenant" }, { key: "platform" }],
        grants: [
          {
            permission: "post.read",
            effect: "allow",
            role: "owner",
            to: { role: "owner" },
            scope: "tenant",
          },
        ],
      },
      personas: "roles",
    });
    expect(provider.roleSources?.[0]?.role.through).toStrictEqual({
      table: "public.roles",
      id: "id",
      column: "key",
      tenant: "tenant_id",
      where: "{row}.key in ('owner') or {row}.tenant_id is not null",
    });
    expect(provider.personas).toBe("roles");
    expect(provider.fixtureRoles).toStrictEqual([
      {
        name: "owner",
        setup:
          "insert into public.memberships (user_id, tenant_id, role_id) values ({user}, {tenant}, (select r.id from public.roles r where r.key = 'owner' and r.tenant_id is null))",
        permissions: ["post.read"],
      },
      {
        name: "platform",
        setup:
          "insert into permdock.user_roles (user_id, role) values ({user}, 'platform')",
        permissions: [],
      },
    ]);
    expect(
      resolvePersonas(provider).map((persona) => persona.name),
    ).toStrictEqual(["owner", "platform"]);
    expect(provider.functions.approverFor).toBeUndefined();
    expect(provider.functions.managedUsers).toBe(
      "permdock.permdock_managed_user_ids({tenant})",
    );
    expect(provider.requires).toContainEqual({
      function: "permdock.permdock_managed_user_ids",
      args: "text",
      role: "authenticated",
    });
  });

  it("fills approverFor from permdock_request_approver_ids", () => {
    const provider = authorizationProvider({
      manifest: withRls({
        helpers: [
          ...supabaseHookManifestFixture.rls.helpers,
          {
            name: "permdock_request_approver_ids",
            args: "p_requester uuid, p_tenant uuid",
            returns: "setof uuid",
            execute: ["authenticated"],
          },
        ],
      }),
      catalog: emptyCatalog,
    });
    expect(provider.functions.approverFor).toBe(
      "permdock.permdock_request_approver_ids({requester}, {tenant})",
    );
  });

  it("passes the request kind's resource to a cover-aware approverFor", () => {
    const provider = authorizationProvider({
      manifest: withRls({
        helpers: [
          ...supabaseHookManifestFixture.rls.helpers,
          {
            name: "permdock_request_approver_ids",
            args: "p_requester uuid, p_tenant uuid, p_resource text DEFAULT NULL::text",
            returns: "setof uuid",
            execute: ["authenticated"],
          },
        ],
      }),
      catalog: emptyCatalog,
    });
    expect(provider.functions.approverFor).toBe(
      "permdock.permdock_request_approver_ids({requester}, {tenant}, pg_catalog.split_part({kind}, '.', 1))",
    );
  });

  it("leaves managedUsers out for a manager table without a tenant column", () => {
    const provider = authorizationProvider({
      manifest: withRls({
        helpers: [
          ...supabaseHookManifestFixture.rls.helpers,
          {
            name: "permdock_managed_user_ids",
            args: "",
            returns: "setof uuid",
            execute: ["authenticated"],
          },
        ],
      }),
      catalog: emptyCatalog,
    });
    expect(provider.functions.managedUsers).toBeUndefined();
    expect(provider.requires).not.toContainEqual(
      expect.objectContaining({
        function: "permdock.permdock_managed_user_ids",
      }),
    );
  });

  it("fills roleIn from permdock_role_in by default and skips it on roleIn: false", () => {
    const manifest = withRls({
      helpers: [
        ...supabaseHookManifestFixture.rls.helpers,
        {
          name: "permdock_role_in",
          args: "p_role text, p_tenant uuid",
          returns: "boolean",
          execute: [],
        },
      ],
    });
    expect(
      Object.keys(
        authorizationProvider({
          manifest,
          catalog: emptyCatalog,
          roleIn: false,
        }).functions,
      ),
    ).not.toContain("roleIn");
    expect(
      authorizationProvider({
        catalog: emptyCatalog,
        manifest: withRls({}),
        roleIn: true,
      }).problems,
    ).toContainEqual(
      expect.stringContaining("roleIn: the manifest's rls.helpers has no"),
    );
    const provider = authorizationProvider({ manifest, catalog: emptyCatalog });
    expect(provider.functions).toMatchObject({
      roleIn: "permdock.permdock_role_in({role}, {tenant})",
    });
    expect(provider.requires).toContainEqual({
      function: "permdock.permdock_role_in",
      args: "text, uuid",
      role: "postgres",
    });
  });

  describe("fixtureRoles", () => {
    const grant = (
      role: string,
      permission: string,
      extra: Record<string, unknown> = {},
    ) => ({
      permission,
      effect: "allow" as const,
      role,
      to: { role },
      scope: "tenant",
      ...extra,
    });
    const catalog = {
      ...emptyCatalog,
      resources: { post: { id: "id", schema: null } },
      permissions: ["archive", "delete", "read", "update"].map((action) => ({
        key: `post.${action}`,
        scope: `post:${action}`,
        resource: "post",
        action,
        arity: "instance",
        meta: {},
        usages: [],
        rowConditions: action === "delete",
      })),
      roles: [
        { key: "owner", on: "tenant", for: ["staff"] },
        { key: "viewer", on: "tenant" },
        { key: "lead", on: "team" },
        { key: "support" },
      ],
      grants: [
        grant("owner", "post.read"),
        grant("owner", "post.update"),
        grant("owner", "post.update", { effect: "deny" }),
        grant("owner", "post.delete", { where: { status: "draft" } }),
        grant("owner", "post.archive", { scope: "team" }),
        grant("viewer", "post.read"),
      ],
    };
    const membership = (
      entry: Partial<SupabaseHookManifest["rls"]["memberships"][number]>,
    ) => ({
      table: "public.memberships",
      user: { column: "user_id" },
      scope: { column: "scope" },
      id: { column: "scope_id" },
      role: { column: "role" },
      via: { column: "kind" },
      columns: ["user_id", "scope", "scope_id", "role", "kind"],
      ...entry,
    });
    const build = (
      rls: Partial<SupabaseHookManifest["rls"]>,
      fixtureRoles?: readonly string[],
      withoutRoles = false,
    ) => {
      const { roles, ...manifestRls } = withRls(rls).rls;
      return authorizationProvider({
        manifest: {
          ...supabaseHookManifestFixture,
          rls: withoutRoles ? manifestRls : { ...manifestRls, roles },
          ...(fixtureRoles === undefined ? {} : { fixtureRoles }),
        },
        catalog,
        personas: "roles",
      });
    };

    it("writes the scope, the kind a role is held for, and the keys held at the tenant", () => {
      const provider = build({ memberships: [membership({})] }, ["owner"]);
      expect(provider.fixtureRoles).toStrictEqual([
        {
          name: "owner",
          setup:
            "insert into public.memberships (user_id, scope_id, scope, kind, role) values ({user}, {tenant}, 'tenant', 'staff', 'owner')",
          permissions: ["post.read"],
        },
      ]);
      expect(provider.problems).toBeUndefined();
    });

    it("writes a mapped value, fixed roles and a composite role set", () => {
      expect(
        build(
          {
            memberships: [
              membership({
                role: { column: "tier", map: { admin: "owner", user: null } },
              }),
            ],
          },
          ["owner"],
        ).fixtureRoles?.[0]?.setup,
      ).toBe(
        "insert into public.memberships (user_id, scope_id, scope, kind, tier) values ({user}, {tenant}, 'tenant', 'staff', 'admin')",
      );
      expect(
        build(
          {
            memberships: [
              membership({ role: { column: "kind", map: { admin: "owner" } } }),
            ],
          },
          ["owner"],
        ).problems,
      ).toStrictEqual([
        "fixtureRoles: owner through public.memberships: kind would hold two values.",
      ]);
      expect(
        build(
          {
            memberships: [
              membership({
                scope: { value: "tenant" },
                via: { value: "staff" },
                role: { value: ["viewer"] },
              }),
            ],
          },
          ["viewer"],
        ).fixtureRoles?.[0]?.setup,
      ).toBe(
        "insert into public.memberships (user_id, scope_id) values ({user}, {tenant})",
      );
      expect(
        build(
          {
            memberships: [
              membership({
                scope: { value: "tenant" },
                via: { value: "staff" },
                id: { column: "organization_id" },
                role: {
                  column: "organization_id",
                  through: {
                    table: "better_supabase.membership_roles",
                    id: "organization_id",
                    column: "role",
                    on: {
                      organization_id: "organization_id",
                      user_id: "user_id",
                    },
                  },
                },
              }),
            ],
          },
          ["viewer"],
        ).fixtureRoles?.[0]?.setup,
      ).toBe(
        "insert into public.memberships (user_id, organization_id) values ({user}, {tenant}); insert into better_supabase.membership_roles (organization_id, user_id, role) values ({tenant}, {user}, 'viewer')",
      );
    });

    it("names the roles it can write no setup for and leaves them out", () => {
      const provider = build(
        {
          memberships: [
            membership({ role: { column: "kind", map: { admin: "owner" } } }),
          ],
        },
        ["viewer", "lead", "support", "ghost"],
        true,
      );
      expect(provider.fixtureRoles).toStrictEqual([]);
      expect(provider.problems).toStrictEqual([
        "fixtureRoles: viewer through public.memberships: no role column can hold the role.",
        "fixtureRoles: lead is a team role, not one of the tenant scope tenant.",
        "fixtureRoles: global role support: the manifest has no rls.roles table.",
        "fixtureRoles: the catalog has no role ghost.",
      ]);
      expect(
        build(
          {
            memberships: [
              membership({
                user: {
                  column: "profile_id",
                  through: {
                    table: "public.profiles",
                    id: "id",
                    column: "user_id",
                  },
                },
              }),
            ],
          },
          ["owner"],
        ).problems,
      ).toContainEqual(
        "fixtureRoles: owner through public.memberships: the user id is read through another table.",
      );
    });
  });

  it("counts every column of a composite role reference as deciding", () => {
    const manifest = supabaseHookManifest(
      [{ name: "organization", key: "organization_id" }],
      {
        policy: "p.ts",
        supabase: {
          hook: {
            memberships: [
              junctionMembershipSource({
                table: "memberships",
                scope: "organization",
                id: "organization_id",
                roles: {
                  through: "membership_roles",
                  on: {
                    organization_id: "organization_id",
                    user_id: "user_id",
                  },
                  column: "role",
                },
              }),
            ],
          },
        },
      },
    );
    expect(
      authorizationProvider({
        manifest: {
          ...manifest,
          names: supabaseHookManifestFixture.names,
          fixtureRoles: [],
        },
      }).decidingColumns,
    ).toStrictEqual([
      "public.membership_roles.organization_id",
      "public.membership_roles.role",
      "public.membership_roles.user_id",
      "public.memberships.organization_id",
      "public.memberships.user_id",
    ]);
  });

  it("names team_ids_truncated as tokenHook.teamIdsTruncatedClaim when the hook writes teams", () => {
    const claims = [
      ...supabaseHookManifestFixture.claims,
      { name: "team_ids", source: "permdock", budget: true },
      { name: "team_ids_truncated", source: "permdock", budget: false },
    ];
    expect(
      authorizationProvider({
        manifest: { ...supabaseHookManifestFixture, claims },
      }).tokenHook?.teamIdsTruncatedClaim,
    ).toBe("team_ids_truncated");
    expect(
      authorizationProvider({ manifest: supabaseHookManifestFixture })
        .tokenHook,
    ).not.toHaveProperty("teamIdsTruncatedClaim");
  });

  it("types provider keys from the permission tree", () => {
    const permissions = definePermissions({
      post: permissionResource({ actions: ["read"] }),
    });
    const provider = authorizationProvider({
      manifest: supabaseHookManifestFixture,
      catalog: emptyCatalog,
      permissions,
    });
    expectTypeOf<
      NonNullable<(typeof provider)["permissions"]>[number]["key"]
    >().toEqualTypeOf<"post.read">();
  });

  it("names a role set read over a composite reference as rolesTable", () => {
    const membership = {
      table: "better_supabase.memberships",
      user: { column: "user_id" },
      scope: { value: "tenant" },
      id: { column: "organization_id" },
      columns: ["user_id", "organization_id"],
    } as const;
    const provider = authorizationProvider({
      manifest: withRls({
        memberships: [
          {
            ...membership,
            role: {
              column: "organization_id",
              through: {
                table: "better_supabase.membership_roles",
                id: "organization_id",
                column: "role",
                on: { organization_id: "organization_id", user_id: "user_id" },
              },
            },
          },
          {
            ...membership,
            table: "public.memberships",
            role: { column: "role" },
          },
        ],
      }),
    });
    expect(provider.memberships).toStrictEqual([
      {
        table: "better_supabase.memberships",
        userColumn: "user_id",
        scope: { value: "tenant" },
        idColumn: "organization_id",
        rolesTable: "better_supabase.membership_roles",
      },
      {
        table: "public.memberships",
        userColumn: "user_id",
        scope: { value: "tenant" },
        idColumn: "organization_id",
      },
    ]);
    expect(provider).not.toHaveProperty("roleSources");
  });

  it("checks custom roles through permdock_can_assign_any at the tenant scope", async () => {
    const helper = (
      name: string,
      args: string,
      execute = ["authenticated"],
    ) => ({ name, args, returns: "boolean", execute });
    const provider = authorizationProvider({
      catalog: emptyCatalog,
      manifest: withRls({
        customRoles: true,
        helpers: [
          ...supabaseHookManifestFixture.rls.helpers,
          helper("permdock_can_assign", "p_role text, p_scope_id text"),
          helper(
            "permdock_can_assign_for",
            "p_user uuid, p_role text, p_scope_id text",
            [],
          ),
          helper(
            "permdock_can_assign_any",
            "p_role text, p_tenant uuid, p_scope text, p_scope_id text",
          ),
          helper(
            "permdock_can_assign_any_for",
            "p_user uuid, p_role text, p_tenant uuid, p_scope text, p_scope_id text",
            [],
          ),
        ],
      }),
    });
    await expect(testAuthorizationProvider(provider)).resolves.toBeDefined();
    expect(provider.functions).toMatchObject({
      canAssign:
        "permdock.permdock_can_assign_any({role}, {tenant}, '{scope}', {tenant}::text)",
      canAssignFor:
        "permdock.permdock_can_assign_any_for({user}, {role}, {tenant}, '{scope}', {tenant}::text)",
    });
    expect(provider.requires).toStrictEqual(
      expect.arrayContaining([
        {
          function: "permdock.permdock_can_assign_any",
          args: "text, uuid, text, text",
          role: "authenticated",
        },
        {
          function: "permdock.permdock_can_assign_any_for",
          args: "uuid, text, uuid, text, text",
          role: "postgres",
        },
      ]),
    );
    expect(
      provider.requires?.map((requirement) => requirement.function),
    ).not.toContain("permdock.permdock_can_assign");
    expect(provider.problems).toBeUndefined();
  });

  it("keeps the declared-role check below the root scope and says so", () => {
    const provider = authorizationProvider({
      catalog: emptyCatalog,
      scope: "project",
      manifest: withRls({
        customRoles: true,
        scopes: [
          { name: "tenant", type: "uuid" },
          { name: "project", type: "uuid", within: "tenant" },
        ],
        helpers: [
          ...supabaseHookManifestFixture.rls.helpers,
          {
            name: "permitted_project_ids",
            args: "p_grant text",
            returns: "setof uuid",
            execute: ["authenticated"],
          },
          {
            name: "permdock_can_assign",
            args: "p_role text, p_scope_id text",
            returns: "boolean",
            execute: ["authenticated"],
          },
          {
            name: "permdock_can_assign_any",
            args: "p_role text, p_tenant uuid, p_scope text, p_scope_id text",
            returns: "boolean",
            execute: ["authenticated"],
          },
        ],
      }),
    });
    expect(provider.functions.canAssign).toBe(
      "permdock.permdock_can_assign({role}, {tenant}::text)",
    );
    expect(provider.problems).toStrictEqual([
      expect.stringContaining(
        'The tenant scope "project" is not a root scope, so canAssign checks declared roles only',
      ),
    ]);
  });

  it("reads a member's permission keys through permission_keys_for", async () => {
    const provider = authorizationProvider({
      manifest: withRls({
        helpers: [
          ...supabaseHookManifestFixture.rls.helpers,
          {
            name: "permitted_tenant_permission_keys_for",
            args: "p_user uuid, p_id uuid",
            returns: "setof text",
            execute: [],
          },
        ],
      }),
    });
    await expect(testAuthorizationProvider(provider)).resolves.toBeDefined();
    expect(provider.functions.permissionsFor).toBe(
      "array(select permdock.permitted_{scope}_permission_keys_for({user}, {tenant}))",
    );
    expect(provider.requires).toContainEqual({
      function: "permdock.permitted_tenant_permission_keys_for",
      args: "uuid, uuid",
      role: "postgres",
    });
  });

  it("turns an approver permission into the ai-tool isApprover branch", () => {
    const approver = {
      key: "tools.approve",
      scope: "tools:approve",
      resource: "tools",
      action: "approve",
      meta: {},
      kind: "collection",
    } as const;
    const provider = authorizationProvider({
      manifest: supabaseHookManifestFixture,
      approver,
    });
    expect(provider.functions).not.toHaveProperty("canApprove");
    expect(provider).not.toHaveProperty("approvals");
    expect(provider.problems).toContainEqual(
      expect.stringContaining("permdock.permdock_is_approver"),
    );
  });

  describe("approvers", () => {
    const approve = {
      key: "invoice.approve",
      scope: "invoice:approve",
      resource: "invoice",
      action: "approve",
      meta: {},
      kind: "collection",
    } as const;
    const tools = { ...approve, key: "tools.approve" } as const;
    const catalog = {
      ...emptyCatalog,
      permissions: [
        {
          key: "invoice.approve",
          scope: "tenant",
          resource: "invoice",
          action: "approve",
          arity: "collection",
          meta: {},
          usages: [],
          rowConditions: false,
        },
      ],
    };
    const manifest = withRls({
      helpers: [
        ...supabaseHookManifestFixture.rls.helpers,
        {
          name: "permdock_is_approver",
          args: "p_approvers jsonb, p_tenant text",
          returns: "boolean",
          execute: ["authenticated"],
        },
      ],
    });

    it("fills isApprover with one branch per kind and drops canApprove", () => {
      const provider = authorizationProvider({
        manifest,
        catalog,
        approver: tools,
        approvers: {
          "invoice.send": [user("u1"), holder(approve)],
          "support-session": anyOf(user("u1"), holder(approve)),
        },
      });
      expect(provider.functions.isApprover).toBe(
        "case {kind} " +
          `when 'ai-tool' then permdock.permdock_is_approver('{"kind":"permission","permission":"tools.approve"}'::jsonb, ({tenant})::text) ` +
          `when 'invoice.send' then permdock.permdock_is_approver('[{"kind":"user","id":"u1"},{"kind":"permission","permission":"invoice.approve"}]'::jsonb, ({tenant})::text) ` +
          `when 'support-session' then permdock.permdock_is_approver('{"kind":"any-of","of":[{"kind":"user","id":"u1"},{"kind":"permission","permission":"invoice.approve"}]}'::jsonb, ({tenant})::text) ` +
          "else false end",
      );
      expect(provider.functions).not.toHaveProperty("canApprove");
      expect(provider).not.toHaveProperty("approvals");
      expect(provider.requires).toContainEqual({
        function: "permdock.permdock_is_approver",
        args: "jsonb, text",
        role: "postgres",
      });
      expect(provider.problems).toStrictEqual([
        expect.stringContaining("tools.approve is not in the catalog"),
      ]);
    });

    it("keeps an ai-tool entry of its own over approver", () => {
      const provider = authorizationProvider({
        manifest,
        catalog,
        approver: tools,
        approvers: { "ai-tool": user("u1") },
      });
      expect(provider.functions.isApprover).toBe(
        `case {kind} when 'ai-tool' then permdock.permdock_is_approver('{"kind":"user","id":"u1"}'::jsonb, ({tenant})::text) else false end`,
      );
      expect(provider.problems).toBeUndefined();
    });

    it("quotes a kind and approver ids that hold quotes", () => {
      const provider = authorizationProvider({
        manifest,
        catalog,
        approvers: { "o'k": user("it's") },
      });
      expect(provider.functions.isApprover).toContain(
        `when 'o''k' then permdock.permdock_is_approver('{"kind":"user","id":"it''s"}'::jsonb`,
      );
    });

    it("passes {requester} and the kind's resource when the helper takes covers", () => {
      const provider = authorizationProvider({
        manifest: withRls({
          helpers: [
            ...supabaseHookManifestFixture.rls.helpers,
            {
              name: "permdock_is_approver",
              args: "p_approvers jsonb, p_tenant text, p_requester text, p_resource text",
              returns: "boolean",
              execute: ["authenticated"],
            },
          ],
        }),
        catalog,
        approvers: {
          "invoice.send": holder(approve),
          "support-session": user("u1"),
        },
      });
      expect(provider.functions.isApprover).toBe(
        "case {kind} " +
          `when 'invoice.send' then permdock.permdock_is_approver('{"kind":"permission","permission":"invoice.approve"}'::jsonb, ({tenant})::text, ({requester})::text, 'invoice') ` +
          `when 'support-session' then permdock.permdock_is_approver('{"kind":"user","id":"u1"}'::jsonb, ({tenant})::text, ({requester})::text, 'support-session') ` +
          "else false end",
      );
      expect(provider.requires).toContainEqual({
        function: "permdock.permdock_is_approver",
        args: "jsonb, text, text, text",
        role: "postgres",
      });
    });

    it("passes manager() approvers with rls.approvals.managers and reports them without", () => {
      const fourArgs = {
        name: "permdock_is_approver",
        args: "p_approvers jsonb, p_tenant text, p_requester text, p_resource text",
        returns: "boolean",
        execute: ["authenticated"],
      };
      const withManagers = authorizationProvider({
        manifest: withRls({
          helpers: [
            ...supabaseHookManifestFixture.rls.helpers,
            fourArgs,
            {
              name: "permdock_manages",
              args: "p_requester text, p_levels integer",
              returns: "boolean",
              execute: [],
            },
          ],
        }),
        catalog,
        approvers: { "expense.submit": manager({ levels: 2 }) },
      });
      expect(withManagers.functions.isApprover).toBe(
        "case {kind} " +
          `when 'expense.submit' then permdock.permdock_is_approver('{"kind":"manager","levels":2}'::jsonb, ({tenant})::text, ({requester})::text, 'expense') ` +
          "else false end",
      );
      expect(withManagers.problems).toBeUndefined();
      const without = authorizationProvider({
        manifest: withRls({
          helpers: [...supabaseHookManifestFixture.rls.helpers, fourArgs],
        }),
        catalog,
        approvers: { "expense.submit": manager() },
      });
      expect(without.problems).toStrictEqual([
        expect.stringContaining(
          "checks only with rls.approvals.managers, so it matches nobody",
        ),
      ]);
    });

    it("passes better-supabase's {approvers} with requestApprovers, for every kind", () => {
      const covers = withRls({
        helpers: [
          ...supabaseHookManifestFixture.rls.helpers,
          {
            name: "permdock_is_approver",
            args: "p_approvers jsonb, p_tenant text, p_requester text, p_resource text",
            returns: "boolean",
            execute: ["authenticated"],
          },
        ],
      });
      const provider = authorizationProvider({
        manifest: covers,
        catalog,
        approvers: { "invoice.send": holder(approve) },
        requestApprovers: true,
      });
      expect(provider.functions.isApprover).toBe(
        "case {kind} " +
          `when 'invoice.send' then permdock.permdock_is_approver('{"kind":"permission","permission":"invoice.approve"}'::jsonb, ({tenant})::text, ({requester})::text, 'invoice', ({approvers})::jsonb) ` +
          `else permdock.permdock_is_approver(null::jsonb, ({tenant})::text, ({requester})::text, pg_catalog.split_part({kind}, '.', 1), ({approvers})::jsonb) end`,
      );
      expect(provider.requires).toContainEqual({
        function: "permdock.permdock_is_approver",
        args: "jsonb, text, text, text, jsonb",
        role: "postgres",
      });
      expect(
        authorizationProvider({
          manifest: covers,
          catalog,
          requestApprovers: true,
        }).functions.isApprover,
      ).toBe(
        `permdock.permdock_is_approver(null::jsonb, ({tenant})::text, ({requester})::text, pg_catalog.split_part({kind}, '.', 1), ({approvers})::jsonb)`,
      );
      const twoArgs = authorizationProvider({
        manifest,
        catalog,
        requestApprovers: true,
      });
      expect(twoArgs.functions).not.toHaveProperty("isApprover");
      expect(twoArgs.problems).toContainEqual(
        expect.stringContaining("requestApprovers needs the five-argument"),
      );
    });

    it("fills isApproverMany over permdock_approver_request_ids with the same kinds and requestApprovers", () => {
      const helpers = [
        ...supabaseHookManifestFixture.rls.helpers,
        {
          name: "permdock_is_approver",
          args: "p_approvers jsonb, p_tenant text, p_requester text, p_resource text",
          returns: "boolean",
          execute: ["authenticated"],
        },
      ];
      const set = {
        name: "permdock_approver_request_ids",
        args: "p_requests jsonb, p_kinds jsonb, p_current boolean",
        returns: "setof text",
        execute: ["authenticated"],
      };
      const provider = authorizationProvider({
        manifest: withRls({ helpers: [...helpers, set] }),
        catalog,
        approvers: { "invoice.send": holder(approve), "": user("u1") },
        requestApprovers: true,
        isApproverMany: true,
      });
      expect(Reflect.get(provider.functions, "isApproverMany")).toBe(
        `permdock.permdock_approver_request_ids({requests}, '{"invoice.send":{"kind":"permission","permission":"invoice.approve"}}'::jsonb, true)`,
      );
      expect(provider.functions.isApprover).toContain("case {kind}");
      expect(provider.requires).toContainEqual({
        function: "permdock.permdock_approver_request_ids",
        args: "jsonb, jsonb, boolean",
        role: "postgres",
      });
      expect(
        Reflect.get(
          authorizationProvider({
            manifest: withRls({ helpers: [...helpers, set] }),
            catalog,
            approvers: { "invoice.send": holder(approve) },
            isApproverMany: true,
          }).functions,
          "isApproverMany",
        ),
      ).toBe(
        `permdock.permdock_approver_request_ids({requests}, '{"invoice.send":{"kind":"permission","permission":"invoice.approve"}}'::jsonb, false)`,
      );
      expect(
        authorizationProvider({
          manifest: withRls({ helpers: [...helpers, set] }),
          catalog,
          approvers: { "invoice.send": holder(approve) },
        }).functions,
      ).not.toHaveProperty("isApproverMany");
      const unlisted = authorizationProvider({
        manifest: withRls({ helpers }),
        catalog,
        approvers: { "invoice.send": holder(approve) },
        isApproverMany: true,
      });
      expect(unlisted.functions).not.toHaveProperty("isApproverMany");
      expect(unlisted.problems).toContainEqual(
        expect.stringContaining(
          "isApproverMany needs permdock.permdock_approver_request_ids",
        ),
      );
    });

    it("reports approvers SQL cannot check, empty kinds and no kinds", () => {
      const provider = authorizationProvider({
        manifest,
        catalog,
        approvers: {
          "": user("u1"),
          "invoice.send": { kind: "role", role: "admin", scope: "tenant" },
        },
      });
      expect(provider.problems).toStrictEqual([
        expect.stringContaining("empty kind"),
        expect.stringContaining("a role approver"),
      ]);
      expect(provider.functions.isApprover).toContain("'invoice.send'");
      const none = authorizationProvider({ manifest, catalog, approvers: {} });
      expect(none.functions).not.toHaveProperty("isApprover");
      expect(none.problems).toStrictEqual([expect.stringContaining("no kind")]);
    });

    it("sets no approver template without permdock_is_approver", () => {
      const provider = authorizationProvider({
        manifest: supabaseHookManifestFixture,
        catalog: { ...catalog, permissions: [] },
        approver: tools,
        approvers: { "invoice.send": user("u1") },
      });
      expect(provider.functions).not.toHaveProperty("isApprover");
      expect(provider.functions).not.toHaveProperty("canApprove");
      expect(provider.problems).toContainEqual(
        expect.stringContaining("permdock.permdock_is_approver"),
      );
    });

    it("says holder() approvers match nobody below the root scope", () => {
      const nested = withRls({
        scopes: [
          { name: "tenant", type: "uuid" },
          { name: "team", type: "uuid", within: "tenant" },
        ],
        helpers: manifest.rls.helpers,
      });
      const provider = authorizationProvider({
        manifest: nested,
        catalog,
        scope: "team",
        approvers: { "invoice.send": holder(approve) },
      });
      expect(provider.problems).toContainEqual(
        expect.stringContaining('"team" is not a root scope'),
      );
    });
  });

  it("names Postgres id type aliases as better-supabase does and reports others", () => {
    const scoped = (type: string) =>
      authorizationProvider({
        manifest: withRls({
          scopes: [
            { ...defined(supabaseHookManifestFixture.rls.scopes[0]), type },
          ],
        }),
      });
    for (const type of [
      "uuid",
      "text",
      "varchar",
      "Character  Varying",
      "bigint",
      "int8",
      "integer",
      "int",
      "INT4",
    ]) {
      expect(scoped(type).scopes).toStrictEqual([
        { name: "tenant", idType: moduleIdType(type) },
      ]);
    }
    expect(moduleIdType("citext")).toBeUndefined();
    expect(scoped("citext").problems).toContainEqual(
      expect.stringContaining("ids of type citext"),
    );
  });

  describe("permitted", () => {
    it("checks a scope instance against its ids and other resources at the tenant", () => {
      // SAFETY: the example catalog is a valid catalog document.
      const catalog = structuredClone(exampleCatalog) as {
        permissions: { key: string; rowConditions: boolean }[];
      };
      for (const permission of catalog.permissions) {
        permission.rowConditions = true;
      }
      defined(catalog.permissions[0]).rowConditions = false;
      const ids = (scope: string) =>
        `select ids::text from permdock.permitted_${scope}_ids_by_permission({permission}) as ids`;
      expect(
        authorizationProvider({ manifest: exampleManifest, catalog }).functions
          .permitted,
      ).toBe(
        `case when {resource} = 'organization' then {id} in (${ids("organization")}) ` +
          `when {resource} = 'team' then {id} in (${ids("team")}) ` +
          `when {resource} = 'customer' then {id} in (${ids("customer")}) ` +
          `else {permission} in ('${defined(catalog.permissions[0]).key}') and {tenant} in (${ids("organization")}) end`,
      );
    });

    it("refuses other resources when no key is complete in SQL, and checks the tenant without a catalog", () => {
      expect(
        authorizationProvider({
          manifest: supabaseHookManifestFixture,
          catalog: emptyCatalog,
        }).functions.permitted,
      ).toContain("else false and {tenant} in (");
      expect(
        authorizationProvider({ manifest: supabaseHookManifestFixture })
          .functions.permitted,
      ).toContain(
        "else {tenant} in (select ids::text from permdock.permitted_tenant_ids_by_permission({permission}) as ids) end",
      );
    });
  });

  it("lists the catalog's operations as tools, keeping a dotted name as written", async () => {
    const leaf = (key: string) => {
      const [resource = "", action = ""] = key.split(".");
      return {
        key,
        scope: `${resource}:${action}`,
        resource,
        action,
        arity: "collection",
        meta: {},
        usages: [],
        rowConditions: false,
      };
    };
    const catalog = {
      ...emptyCatalog,
      permissions: ["invoice.send", "http.call", "invoice.list"].map(leaf),
      operations: [
        {
          name: "send_invoice",
          permission: "invoice.send",
          meta: { risk: "critical", effects: ["send", "spend", "write"] },
        },
        {
          name: "workflow.node.http",
          permission: "http.call",
          meta: { title: "HTTP request" },
        },
        { name: "list_invoices", permission: "invoice.list", meta: {} },
      ],
    };
    const provider = authorizationProvider({
      manifest: supabaseHookManifestFixture,
      catalog,
    });
    await expect(testAuthorizationProvider(provider)).resolves.toBeDefined();
    const sent = {
      permission: "invoice.send",
      meta: { risk: "high", effects: ["external", "write"] },
    };
    expect(provider.operations).toStrictEqual({
      "ai.tool.send_invoice": sent,
      "mcp.tool.send_invoice": sent,
      "workflow.node.http": {
        permission: "http.call",
        meta: { title: "HTTP request" },
      },
      "ai.tool.list_invoices": { permission: "invoice.list" },
      "mcp.tool.list_invoices": { permission: "invoice.list" },
    });
    expect(
      authorizationProvider({ manifest: supabaseHookManifestFixture }),
    ).not.toHaveProperty("operations");
    expect(provider.delegation).toStrictEqual({
      scopes: {
        "invoice:send": ["invoice.send"],
        "http:call": ["http.call"],
        "invoice:list": ["invoice.list"],
      },
    });
  });

  it("merges the catalog's oauthScopes into delegation.scopes", async () => {
    const leaf = (key: string) => {
      const [resource = "", action = ""] = key.split(".");
      return {
        key,
        scope: `${resource}:${action}`,
        resource,
        action,
        arity: "collection",
        meta: {},
        usages: [],
        rowConditions: false,
      };
    };
    const provider = authorizationProvider({
      manifest: supabaseHookManifestFixture,
      catalog: {
        ...emptyCatalog,
        permissions: ["task.read", "task.update", "task.delete"].map(leaf),
        oauthScopes: [
          { scope: "mcp:read", permissions: ["task.read"] },
          { scope: "mcp:write", permissions: ["task.update", "task.read"] },
          { scope: "task:read", permissions: ["task.update"] },
        ],
      },
    });
    await expect(testAuthorizationProvider(provider)).resolves.toBeDefined();
    expect(provider.delegation).toStrictEqual({
      scopes: {
        "mcp:read": ["task.read"],
        "mcp:write": ["task.read", "task.update"],
        "task:delete": ["task.delete"],
        "task:read": ["task.read", "task.update"],
        "task:update": ["task.update"],
      },
    });
    expect(() =>
      authorizationProvider({
        manifest: supabaseHookManifestFixture,
        catalog: {
          ...emptyCatalog,
          permissions: [leaf("task.read")],
          oauthScopes: [{ scope: "mcp:read", permissions: ["task.gone"] }],
        },
      }),
    ).toThrow(/'task.gone' is not a declared permission key/u);
  });

  it("maps a renamed permission's former scope in delegation.scopes", () => {
    const provider = authorizationProvider({
      manifest: supabaseHookManifestFixture,
      catalog: {
        ...emptyCatalog,
        permissions: [
          {
            key: "doc.read",
            scope: "doc:read",
            resource: "doc",
            action: "read",
            arity: "collection",
            meta: {},
            usages: [],
            rowConditions: false,
            renamedFrom: ["doc.view"],
          },
        ],
      },
    });
    expect(provider.delegation).toStrictEqual({
      scopes: { "doc:read": ["doc.read"], "doc:view": ["doc.read"] },
    });
  });

  describe("delegation.clients", () => {
    const leaf = (key: string) => {
      const [resource = "", action = ""] = key.split(".");
      return {
        key,
        scope: `${resource}:${action}`,
        resource,
        action,
        arity: "collection",
        meta: {},
        usages: [],
        rowConditions: false,
      };
    };
    const catalog = {
      ...emptyCatalog,
      permissions: ["task.read", "task.update"].map(leaf),
      oauthScopes: [
        { scope: "mcp:write", permissions: ["task.read", "task.update"] },
        { scope: "mcp:read", permissions: ["task.read"] },
      ],
    };
    const scopes = {
      "mcp:read": ["task.read"],
      "mcp:write": ["task.read", "task.update"],
      "task:read": ["task.read"],
      "task:update": ["task.update"],
    };
    const manifest = (
      rls: Partial<SupabaseHookManifest["rls"]>,
    ): SupabaseHookManifest => ({
      ...supabaseHookManifestFixture,
      rls: { ...supabaseHookManifestFixture.rls, ...rls },
    });

    it("sends rls.tokenScopes.clients with '*' expanded to the oauthScopes", async () => {
      const provider = authorizationProvider({
        manifest: manifest({
          tokenScopes: true,
          tokenScopeClients: { docs: ["task:read", "openid"], cli: true },
        }),
        catalog,
      });
      await expect(testAuthorizationProvider(provider)).resolves.toBeDefined();
      expect(provider.delegation).toStrictEqual({
        scopes,
        clients: {
          "*": ["mcp:read", "mcp:write"],
          cli: true,
          docs: ["openid", "task:read"],
        },
      });
    });

    it("keeps a configured '*' and sends the default map without clients", () => {
      expect(
        authorizationProvider({
          manifest: manifest({
            tokenScopes: true,
            tokenScopeClients: { "*": true },
          }),
          catalog,
        }).delegation,
      ).toStrictEqual({ scopes, clients: { "*": true } });
      expect(
        authorizationProvider({
          manifest: manifest({ tokenScopes: true }),
          catalog,
        }).delegation,
      ).toStrictEqual({ scopes, clients: { "*": ["mcp:read", "mcp:write"] } });
    });

    it("sends no client map while rls.tokenScopes is off", () => {
      const provider = authorizationProvider({
        manifest: manifest({ tokenScopeClients: { cli: true } }),
        catalog,
      });
      expect(provider.delegation).toStrictEqual({ scopes });
    });
  });

  it("lists interactive-only keys in delegation.interactiveOnly and maps no scope to them", () => {
    const leaf = (key: string, meta: Record<string, unknown> = {}) => {
      const [resource = "", action = ""] = key.split(".");
      return {
        key,
        scope: `${resource}:${action}`,
        resource,
        action,
        arity: "collection",
        meta,
        usages: [],
        rowConditions: false,
      };
    };
    const provider = authorizationProvider({
      manifest: supabaseHookManifestFixture,
      catalog: {
        ...emptyCatalog,
        permissions: [
          leaf("organization.read"),
          leaf("organization.transferOwnership", { interactiveOnly: true }),
          leaf("organization.delete", { interactiveOnly: true }),
        ],
        oauthScopes: [
          {
            scope: "admin",
            permissions: ["organization.read", "organization.delete"],
          },
        ],
      },
    });
    expect(provider.delegation).toStrictEqual({
      scopes: {
        admin: ["organization.read"],
        "organization:read": ["organization.read"],
      },
      interactiveOnly: [
        "organization.delete",
        "organization.transferOwnership",
      ],
    });
  });

  describe("rowHelpers", () => {
    const withRows = (
      resources: Record<string, { rows: string; idType?: string }>,
    ): SupabaseHookManifest => ({
      ...supabaseHookManifestFixture,
      names: {
        schema: "permdock",
        gucPrefix: "permdock",
        claims: { tenant: "tenant_id", role: "role" },
        scopes: {},
        resources,
      },
    });

    const rowsOf = (manifest: SupabaseHookManifest) =>
      authorizationProvider({
        manifest,
        catalog: emptyCatalog,
        rowHelpers: true,
      });

    it("fills rowsWith from the row helpers only when asked", () => {
      expect(
        authorizationProvider({
          manifest: withRows({
            fileNode: { rows: "permitted_file_node_rows", idType: "uuid" },
          }),
          catalog: emptyCatalog,
        }).functions,
      ).not.toHaveProperty("rowsWith");

      const provider = rowsOf(
        withRows({
          fileNode: { rows: "permitted_file_node_rows", idType: "uuid" },
        }),
      );

      expect(provider.functions).toMatchObject({
        rowsWith:
          "permdock.permitted_{resource}_rows({permission}, ({ids})::uuid[])",
        rowsWithFor:
          "permdock.permitted_{resource}_rows_for({user}, {permission})",
      });
      expect(provider.requires).toContainEqual({
        function: "permdock.permitted_file_node_rows",
        args: "text, uuid[]",
        role: "authenticated",
      });
      expect(provider.requires).toContainEqual({
        function: "permdock.permitted_file_node_rows_for",
        args: "uuid, text, jsonb",
        role: "postgres",
      });
    });

    it("casts the candidate ids to a text or configured id type", () => {
      expect(
        rowsOf(
          withRows({
            fileNode: { rows: "permitted_file_node_rows", idType: "text" },
          }),
        ).functions.rowsWith,
      ).toBe(
        "permdock.permitted_{resource}_rows({permission}, ({ids})::text[])",
      );
      const ledger = rowsOf(
        withRows({
          ledger: { rows: "permitted_ledger_rows", idType: "bigint" },
          entry: { rows: "permitted_entry_rows", idType: "bigint" },
        }),
      );
      expect(ledger.functions.rowsWith).toBe(
        "permdock.permitted_{resource}_rows({permission}, ({ids})::bigint[])",
      );
      expect(ledger.requires).toContainEqual({
        function: "permdock.permitted_entry_rows",
        args: "text, bigint[]",
        role: "authenticated",
      });
    });

    it("refuses a row helper whose manifest omits idType", () => {
      const legacy = rowsOf(
        withRows({ fileNode: { rows: "permitted_file_node_rows" } }),
      );
      expect(legacy.functions).not.toHaveProperty("rowsWith");
      expect(legacy.problems).toContainEqual(
        "names.resources.fileNode.idType is missing. Run permdock generate.",
      );
    });

    it("reads every row without candidates when the id types differ", () => {
      const provider = rowsOf(
        withRows({
          ledger: { rows: "permitted_ledger_rows", idType: "bigint" },
          fileNode: { rows: "permitted_file_node_rows", idType: "text" },
        }),
      );
      expect(provider.functions.rowsWith).toBe(
        "permdock.permitted_{resource}_rows({permission})",
      );
      expect(provider.requires).toContainEqual({
        function: "permdock.permitted_file_node_rows",
        args: "text",
        role: "authenticated",
      });
    });

    it("names a missing row helper", () => {
      const none = authorizationProvider({
        manifest: supabaseHookManifestFixture,
        catalog: emptyCatalog,
        rowHelpers: true,
      });

      expect(none.functions).not.toHaveProperty("rowsWith");
      expect(none.problems).toContainEqual(
        expect.stringContaining("names no permitted_<resource>_rows helper"),
      );
    });
  });
});

describe("authorizationProvider tables", () => {
  it("derives tables by default when catalog is provided and skips on tables: false", () => {
    const provider = authorizationProvider({
      manifest: exampleManifest,
      catalog: exampleCatalog,
    });
    expect(provider.tables?.["public.staff"]).toStrictEqual({
      share: "row",
      permissions: [],
    });
    expect(provider.personas).toBe("roles");

    const disabled = authorizationProvider({
      manifest: exampleManifest,
      catalog: exampleCatalog,
      tables: false,
      personas: [],
    });
    expect(disabled.tables).toBeUndefined();
    expect(disabled.personas).toBeUndefined();
  });

  it("shares a table per tenant only when every select key is held at the tenant scope", () => {
    const manifest = parseSupabaseManifest(exampleManifest);
    const provider = authorizationProvider({
      manifest: { ...manifest, rls: { ...manifest.rls, tableReads: [] } },
      catalog: exampleCatalog,
    });
    expect(provider.tables).toStrictEqual({
      quotes: { share: "row", permissions: ["quotes.list", "quotes.read"] },
      staff: { share: "tenant", permissions: ["staff.list", "staff.read"] },
    });
  });

  it("answers from rls.tableReads when the manifest has it", () => {
    const provider = authorizationProvider({
      manifest: exampleManifest,
      catalog: exampleCatalog,
    });
    expect(provider.tables?.["public.staff"]).toStrictEqual({
      share: "row",
      permissions: [],
    });
    expect(provider.tables?.["staff"]).toBeUndefined();
  });

  it("reports a missing catalog", () => {
    const provider = authorizationProvider({
      manifest: exampleManifest,
      tables: true,
    });
    expect(provider.tables).toBeUndefined();
    expect(provider.problems?.join(" ")).toContain("tables: true");
  });

  it("derives tenantFilters by default from rls.tenantPureHelpers and skips on tenantFilters: false", () => {
    const manifest = withRls({
      tenantPureHelpers: [
        {
          name: "permdock.permdock_tenant_has",
          keyArgument: "p_grant",
          keyPosition: 0,
          tenantArgument: "p_tenant",
        },
      ],
    });
    const enabled = authorizationProvider({ manifest, catalog: emptyCatalog });
    expect(
      enabled.permissionFilters?.["permdock.permdock_tenant_has"],
    ).toStrictEqual({ keyArgument: 0, tenantArgument: 1 });
    const disabled = authorizationProvider({
      manifest,
      catalog: emptyCatalog,
      tenantFilters: false,
    });
    expect(
      disabled.permissionFilters?.["permdock.permdock_tenant_has"],
    ).toBeUndefined();
  });
});

describe("authorizationProvider sharedFunctions", () => {
  const withFunctions = (): ReturnType<typeof parseSupabaseManifest> => {
    const manifest = parseSupabaseManifest(exampleManifest);
    return {
      ...manifest,
      rls: {
        ...manifest.rls,
        tableReads: [
          {
            table: "public.orders",
            share: "tenant",
            column: "organization_id",
            permissions: ["orders.read"],
          },
        ],
        sharedFunctions: [
          {
            function: "public.page_payload",
            tables: ["public.orders"],
            permissions: ["orders.read"],
          },
        ],
      },
    };
  };

  it("copies rls.sharedFunctions by default and skips on sharedFunctions: false", () => {
    const provider = authorizationProvider({
      manifest: withFunctions(),
      catalog: exampleCatalog,
    });
    expect(provider.sharedFunctions).toStrictEqual({
      "public.page_payload": {
        tables: ["public.orders"],
        permissions: ["orders.read"],
      },
    });
    const disabled = authorizationProvider({
      manifest: withFunctions(),
      catalog: exampleCatalog,
      sharedFunctions: false,
    });
    expect(disabled.sharedFunctions).toBeUndefined();
  });

  it("names the missing tables option when tables is disabled", () => {
    const provider = authorizationProvider({
      manifest: withFunctions(),
      catalog: exampleCatalog,
      tables: false,
      sharedFunctions: true,
    });
    expect(provider.sharedFunctions).toBeUndefined();
    expect(provider.problems?.join(" ")).toContain("needs tables: true");
  });
});

describe("managing scopes (partners) contract", () => {
  it("lists the partner scope, keeps tenantScope on the root, exposes interactiveOnly and accepts {sessionKind}", () => {
    const manifest = {
      ...supabaseHookManifestFixture,
      rls: {
        ...supabaseHookManifestFixture.rls,
        scopes: [
          { name: "organization", type: "uuid" },
          { name: "partner", type: "uuid", manages: "organization" },
        ],
        helpers: [
          ...supabaseHookManifestFixture.rls.helpers.map((helper) => ({
            ...helper,
            name: helper.name.replace("_tenant_", "_organization_"),
          })),
          {
            name: "permitted_partner_ids",
            args: "p_grant text",
            returns: "setof uuid",
            execute: ["authenticated"],
          },
          {
            name: "member_partner_ids",
            args: "",
            returns: "setof uuid",
            execute: ["authenticated"],
          },
          {
            name: "permdock_can_assign",
            args: "p_role text, p_scope_id text",
            returns: "boolean",
            execute: ["authenticated"],
          },
        ],
      },
    };
    const catalog = {
      ...emptyCatalog,
      permissions: [
        {
          key: "partner.organization.read",
          resource: "partner.organization",
          action: "read",
          scope: "partner",
          arity: "collection",
          meta: {},
          rowConditions: false,
          usages: [],
        },
        {
          key: "partner.user.impersonate",
          resource: "partner.user",
          action: "impersonate",
          scope: "partner",
          arity: "collection",
          meta: { interactiveOnly: true },
          rowConditions: false,
          usages: [],
        },
      ],
    };
    const provider = authorizationProvider({ manifest, catalog });
    expect(provider.tenantScope).toBe("organization");
    expect(provider.scopes).toStrictEqual([
      { name: "organization", idType: "uuid" },
      { name: "partner", idType: "uuid" },
    ]);
    expect(provider.delegation?.interactiveOnly).toStrictEqual([
      "partner.user.impersonate",
    ]);
    expect(provider.versions).toStrictEqual({
      function: "permdock.authz_version_for",
      bump: "permdock.permdock_bump_authz_version_for({users})",
    });
    const fill = (
      template: string,
      values: Readonly<Record<string, string>>,
    ): string =>
      template.replaceAll(/\{([A-Za-z]+)\}/gu, (match, key: string) =>
        key in values ? (values[key] ?? match) : match,
      );
    expect(
      fill(provider.functions.canAssign ?? "", {
        role: "role",
        tenant: "add_partner_member.partner",
        scope: "'partner'",
        sessionKind: "'reseller_support'",
      }),
    ).toBe(
      "permdock.permdock_can_assign(role, add_partner_member.partner::text)",
    );
    expect(
      fill(provider.functions.idsWith, {
        scope: "partner",
        permission: "'partner.organization.read'",
        sessionKind: "'reseller_support'",
      }),
    ).toBe(
      "permdock.permitted_partner_ids_by_permission('partner.organization.read')",
    );
    expect(
      fill(provider.functions.isPlatform, {
        permission: "'platform.admin'",
        sessionKind: "'reseller_support'",
      }),
    ).toBe("permdock.permdock_has_permission('platform.admin')");
  });
});
