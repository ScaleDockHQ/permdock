import { afterAll, beforeAll, expect, test } from "vitest";

import type { Stack } from "./stack.ts";

import { permdockFor } from "../../src/permdock.ts";
import { permissions } from "../../src/permissions.ts";
import {
  ok,
  openStack,
  refresh,
  rlsUpdates,
  visibleProjects,
} from "./stack.ts";

/*
 * Runs against the example's local stack (`pnpm supabase:start`): real Auth
 * issues tokens through the generated hook, PostgREST applies the generated
 * policies, and the in-process check reads the same tokens.
 */
let stack: Stack;
beforeAll(async () => {
  stack = await openStack();
});
afterAll(async () => {
  await stack.cleanup();
});

test("a member is allowed and a non-member refused, in RLS and in process", async () => {
  const acme = await stack.org("Acme");
  const member = await stack.user("member");
  const outsider = await stack.user("outsider");
  await stack.join(member, acme, "member");
  await refresh(member.client);
  const app = permdockFor(stack.env);

  expect(await visibleProjects(member.client)).toEqual([acme.project.id]);
  expect(await rlsUpdates(member.client, acme.project)).toBe(1);
  expect(
    (await app.fromClient(member.client)).can(
      permissions.project.update,
      acme.project,
    ),
  ).toBe(true);

  expect(await visibleProjects(outsider.client)).toEqual([]);
  expect(await rlsUpdates(outsider.client, acme.project)).toBe(0);
  expect(
    (await app.fromClient(outsider.client)).can(
      permissions.project.read,
      acme.project,
    ),
  ).toBe(false);
});

test("a role change shows in RLS at once and in process after the refresh", async () => {
  const globex = await stack.org("Globex");
  const viewer = await stack.user("viewer");
  await stack.join(viewer, globex, "viewer");
  await refresh(viewer.client);
  const app = permdockFor(stack.env);
  const canUpdate = async (): Promise<boolean> =>
    (await app.fromClient(viewer.client)).can(
      permissions.project.update,
      globex.project,
    );

  expect(await rlsUpdates(viewer.client, globex.project)).toBe(0);
  expect(await canUpdate()).toBe(false);

  ok(
    await stack.admin
      .from("organization_members")
      .update({ role: "member" })
      .eq("organization_id", globex.id)
      .eq("user_id", viewer.id),
  );
  // The change bumped the user's authorization version, so the old token is
  // stale. RLS sees that and reads the membership table at once; the
  // in-process check keeps the token's roles until the refresh, except for
  // permissions the policy marks `fresh`.
  expect(await rlsUpdates(viewer.client, globex.project)).toBe(1);
  expect(await canUpdate()).toBe(false);

  await refresh(viewer.client);
  expect(await rlsUpdates(viewer.client, globex.project)).toBe(1);
  expect(await canUpdate()).toBe(true);
});
