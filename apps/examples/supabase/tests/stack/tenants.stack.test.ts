import { setActiveTenant } from "permdock/supabase";
import { afterAll, beforeAll, expect, test } from "vitest";

import type { Stack } from "./stack.ts";

import { permdockFor } from "../../src/permdock.ts";
import { permissions } from "../../src/permissions.ts";
import {
  busyUser,
  claimsOf,
  openStack,
  refresh,
  rlsUpdates,
  visibleProjects,
} from "./stack.ts";

let stack: Stack;
beforeAll(async () => {
  stack = await openStack();
});
afterAll(async () => {
  await stack.cleanup();
});

test("setActiveTenant names the tenant RLS and the in-process check agree on", async () => {
  const first = await stack.org("First");
  const second = await stack.org("Second");
  const switcher = await stack.user("switcher");
  await stack.join(switcher, first, "member");
  await stack.join(switcher, second, "viewer");
  await refresh(switcher.client);

  // Nothing stored yet: the hook names a tenant the user holds.
  expect([first.id, second.id]).toContain(
    (await claimsOf(switcher.client))["tenant_id"],
  );

  expect(
    await setActiveTenant(stack.admin, {
      user: switcher.id,
      tenant: second.id,
    }),
  ).toEqual({ ok: true });
  await refresh(switcher.client);
  expect((await claimsOf(switcher.client))["tenant_id"]).toBe(second.id);
  expect(await visibleProjects(switcher.client)).toEqual([second.project.id]);

  const check = await permdockFor(stack.env).fromClient(switcher.client);
  const agreement = await Promise.all(
    [first, second].map(async (org) => ({
      rls: (await rlsUpdates(switcher.client, org.project)) === 1,
      app: check.can(permissions.project.update, org.project),
    })),
  );
  for (const { rls, app } of agreement) {
    expect(app).toBe(rls);
  }
});

test("a user past the claim budget reaches any of its organizations", async () => {
  const { busy, many } = await busyUser(stack, "busy");
  const claims = await claimsOf(busy.client);
  expect(claims["memberships_truncated"]).toBe(true);
  expect(JSON.stringify(claims["memberships"]).length).toBeLessThanOrEqual(384);

  const last = many.at(-1);
  if (last === undefined) {
    throw new Error("no organizations");
  }
  expect(
    await setActiveTenant(stack.admin, { user: busy.id, tenant: last.id }),
  ).toEqual({ ok: true });
  await refresh(busy.client);
  expect((await claimsOf(busy.client))["tenant_id"]).toBe(last.id);

  expect(await visibleProjects(busy.client)).toEqual([last.project.id]);
  const check = await permdockFor(stack.env).fromClient(busy.client);
  expect(check.can(permissions.project.read, last.project)).toBe(true);
  expect(check.can(permissions.project.update, last.project)).toBe(false);
});
