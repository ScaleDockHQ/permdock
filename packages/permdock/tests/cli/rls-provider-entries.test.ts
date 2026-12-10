import { join } from "node:path";
import { describe, expect, it } from "vitest";

import type { PermDockConfig } from "../../src/cli/types.ts";
import type { Policy } from "../../src/index.ts";
import type { SupabaseManifest } from "../../src/supabase/manifest.ts";

import {
  providerEntries,
  withProviderEntries,
} from "../../src/cli/rls/provider-entries.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";
import { betterSupabaseManifest } from "../../src/testing/fixtures/index.ts";
import fieldWritesConfig from "./fixtures/field-writes-app/permdock.config.ts";
import { policy as fieldWritesPolicy } from "./fixtures/field-writes-app/src/policy.ts";

const FIXTURE = join(import.meta.dirname, "fixtures/field-writes-app");

// SAFETY: the fixture config is a PermDockConfig literal without its type annotation.
const writesConfig = fieldWritesConfig as PermDockConfig;
// SAFETY: the fixture policy is a Policy over the fixture's permissions.
const writesPolicy = fieldWritesPolicy as unknown as Policy;

const logged = definePermissions({
  care_plan: resource({
    actions: ["read", "update"],
    relations: { org: { field: "org_id", memberOf: "org" } },
    audit: { reads: "logged", purposes: ["treatment"] },
  }),
  note: resource({
    actions: ["read"],
    relations: { org: { field: "org_id", memberOf: "org" } },
  }),
});

// SAFETY: a typed policy is a Policy over its own keys.
const loggedPolicy = definePolicy(logged, {
  scopes: { org: { key: "org_id" } },
  roles: [
    role("nurse", [allow([logged.care_plan.read, logged.note.read])], {
      on: "org",
    }),
  ],
  subject: () => null,
}) as unknown as Policy;

const loggedConfig: PermDockConfig = {
  permissions: "./permissions.ts",
  policy: "./policy.ts",
  rls: { tables: { care_plan: "care_plans" } },
};

describe(providerEntries, () => {
  it("lists the tables rls.fieldWrites guards, with their columns", () => {
    expect(providerEntries(writesConfig, writesPolicy, FIXTURE)).toStrictEqual({
      fieldWrites: [
        { table: "public.employees", columns: ["id", "orgId", "salary"] },
        {
          table: "public.invoice",
          columns: [
            "amount",
            "docstatus",
            "id",
            "lines",
            "orgId",
            "paymentReference",
            "title",
          ],
        },
      ],
    });
  });

  it("lists the field views rls.fields writes", () => {
    const config: PermDockConfig = {
      ...writesConfig,
      rls: { ...writesConfig.rls, fieldWrites: false, fields: "views" },
    };
    expect(providerEntries(config, writesPolicy, FIXTURE)).toStrictEqual({
      fieldViews: [
        { table: "public.employees", view: "public.employees_visible" },
      ],
    });
  });

  it("lists each logged resource with its read function and read keys", () => {
    expect(providerEntries(loggedConfig, loggedPolicy, "/repo")).toStrictEqual({
      loggedReads: [
        {
          table: "public.care_plans",
          resource: "care_plan",
          function: "permdock.permdock_read_care_plan",
          permissions: ["care_plan.read"],
        },
      ],
    });
  });
});

describe(withProviderEntries, () => {
  it("adds the entries to the manifest's rls", () => {
    const manifest = withProviderEntries(
      "/repo",
      loggedConfig,
      loggedPolicy,
      betterSupabaseManifest,
    );
    expect(manifest.rls.loggedReads).toHaveLength(1);
    expect(manifest.rls.fieldWrites).toBeUndefined();
  });

  it("returns the manifest unchanged for a config the generator refuses", () => {
    const refused: PermDockConfig = {
      ...loggedConfig,
      rls: { ...loggedConfig.rls, revokeColumns: true },
    };
    const manifest: SupabaseManifest = betterSupabaseManifest;
    expect(withProviderEntries("/repo", refused, loggedPolicy, manifest)).toBe(
      manifest,
    );
  });
});
