import type { SupabaseClient } from "@supabase/supabase-js";

import { createServerClient } from "@supabase/ssr";
import { definePermDock } from "permdock/supabase";
import { afterAll, beforeAll, expect, test } from "vitest";

import type { Stack } from "./stack.ts";

import { fetchJwks } from "../../src/jwks.ts";
import { adminClient, permdockFor } from "../../src/permdock.ts";
import { permissions } from "../../src/permissions.ts";
import { policy } from "../../src/policy.ts";
import { renameProject } from "../../src/rename-project.ts";
import { busyUser, claimsOf, openStack, refresh } from "./stack.ts";

let stack: Stack;
beforeAll(async () => {
  stack = await openStack();
});
afterAll(async () => {
  await stack.cleanup();
});

/**
 * A `@supabase/ssr` server client holding the session of `client`, in a cookie
 * jar.
 */
async function ssrClientFor(client: SupabaseClient): Promise<SupabaseClient> {
  const { data } = await client.auth.getSession();
  const jar = new Map<string, string>();
  const ssr = createServerClient(stack.env.url, stack.env.publishableKey, {
    cookies: {
      getAll: () => [...jar].map(([name, value]) => ({ name, value })),
      setAll: (cookies: readonly { name: string; value: string }[]) => {
        for (const cookie of cookies) {
          jar.set(cookie.name, cookie.value);
        }
      },
    },
  });
  const { error } = await ssr.auth.setSession({
    access_token: data.session?.access_token ?? "",
    refresh_token: data.session?.refresh_token ?? "",
  });
  if (error !== null) {
    throw error;
  }
  return ssr;
}

test("@supabase/ssr and @supabase/server read the same session", async () => {
  const initech = await stack.org("Initech");
  const member = await stack.user("ssr-member");
  const viewer = await stack.user("ssr-viewer");
  await stack.join(member, initech, "member");
  await stack.join(viewer, initech, "viewer");
  await Promise.all([refresh(member.client), refresh(viewer.client)]);
  const app = permdockFor(stack.env);

  const ssr = await ssrClientFor(member.client);
  expect(
    (await app.fromClient(ssr)).can(
      permissions.project.update,
      initech.project,
    ),
  ).toBe(true);

  const handler = renameProject(
    { ...stack.env, jwks: await fetchJwks(stack.env.url) },
    app,
  );
  const status = async (client: SupabaseClient): Promise<number> => {
    const token =
      (await client.auth.getSession()).data.session?.access_token ?? "";
    const response = await handler(
      new Request("http://localhost/projects", {
        method: "PATCH",
        headers: {
          authorization: `Bearer ${token}`,
          apikey: stack.env.publishableKey,
        },
        body: JSON.stringify({ id: initech.project.id, name: "Renamed" }),
      }),
    );
    return response.status;
  };
  expect(await status(member.client)).toBe(200);
  expect(await status(viewer.client)).toBe(403);
});

test("a source that cannot reach its schema reports why", async () => {
  // A truncated token makes the in-process check read the sources.
  const { busy, many } = await busyUser(stack, "misconfigured");
  const errors: string[] = [];
  // `permdock` is not an exposed schema: the wrappers live in `public`.
  const wrong = definePermDock(policy, {
    client: () => adminClient(stack.env),
    api: { schema: "permdock" },
    onSourceCall: (call) => {
      if (call.error !== undefined) {
        errors.push(call.error);
      }
    },
  });
  const [first] = many;
  if (first === undefined) {
    throw new Error("no organizations");
  }
  const check = await wrong.fromClaims(await claimsOf(busy.client));
  check.can(permissions.project.read, first.project);
  expect(errors.join("\n")).toMatch(
    /does not expose the permdock schema.*PD159/u,
  );
});
