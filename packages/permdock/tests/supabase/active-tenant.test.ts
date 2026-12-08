import { describe, expect, it } from "vitest";

import type { SupabaseAdminAuthClient } from "../../src/supabase/index.ts";

import { setActiveTenant } from "../../src/supabase/index.ts";

function admin(
  error: unknown = null,
): SupabaseAdminAuthClient & { readonly calls: unknown[][] } {
  const calls: unknown[][] = [];
  return {
    calls,
    auth: {
      admin: {
        updateUserById: async (uid, attributes) => {
          calls.push([uid, attributes]);
          return { error };
        },
      },
    },
  };
}

describe(setActiveTenant, () => {
  it("writes the tenant to app_metadata under the hook's key", async () => {
    const client = admin();
    expect(
      await setActiveTenant(client, { user: "u1", tenant: "org-b" }),
    ).toStrictEqual({ ok: true });
    await setActiveTenant(client, {
      user: "u1",
      tenant: null,
      key: "active_team",
    });
    expect(client.calls).toStrictEqual([
      ["u1", { app_metadata: { active_organization: "org-b" } }],
      ["u1", { app_metadata: { active_team: null } }],
    ]);
  });

  it("returns the Auth error and refuses an unsafe key or an empty user", async () => {
    const failure = { message: "User not found" };
    expect(
      await setActiveTenant(admin(failure), { user: "u1", tenant: "org-b" }),
    ).toStrictEqual({ ok: false, error: failure });
    await expect(
      setActiveTenant(admin(), { user: "u1", tenant: "x", key: "a-b" }),
    ).rejects.toThrow(/unsafe/u);
    await expect(
      setActiveTenant(admin(), { user: "", tenant: "x" }),
    ).rejects.toThrow(/user id/u);
  });
});
