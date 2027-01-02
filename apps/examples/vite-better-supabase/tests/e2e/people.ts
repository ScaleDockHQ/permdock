import type { Page } from "@playwright/test";
import type { SupabaseClient } from "@supabase/supabase-js";

import { expect } from "@playwright/test";
import { createClient } from "@supabase/supabase-js";
import { randomBytes } from "node:crypto";

import type { Database } from "../../src/supabase/generated.ts";

import { stackStatus } from "../../scripts/stack.ts";

const stack = stackStatus();
const noSession = {
  auth: { persistSession: false, autoRefreshToken: false },
} as const;

export type Client = SupabaseClient<Database>;
export type Role = "owner" | "helper" | "player";

/** Reads what is really stored: the secret key bypasses row security. */
export const admin: Client = createClient<Database>(
  stack.API_URL,
  stack.SECRET_KEY,
  noSession,
);

export type Person = {
  readonly id: string;
  readonly email: string;
  readonly password: string;
  /** The person's own session, for calls that skip the page. */
  readonly client: Client;
};

export async function person(label: string): Promise<Person> {
  const email = `${label}-${randomBytes(6).toString("hex")}@example.test`;
  const password = randomBytes(24).toString("base64url");
  const created = await admin.auth.admin.createUser({
    email,
    password,
    email_confirm: true,
  });
  if (created.error !== null) {
    throw created.error;
  }
  const client = createClient<Database>(
    stack.API_URL,
    stack.PUBLISHABLE_KEY,
    noSession,
  );
  const signedIn = await client.auth.signInWithPassword({ email, password });
  if (signedIn.error !== null) {
    throw signedIn.error;
  }
  return { id: created.data.user.id, email, password, client };
}

/** A world `owner` makes, as the page does. */
export async function world(owner: Person, name: string): Promise<string> {
  const { data, error } = await owner.client.rpc("create_world", {
    p_name: name,
  });
  if (error !== null) {
    throw error;
  }
  return data;
}

/** Writes a membership as a trusted backend. */
export async function seat(
  worldId: string,
  member: Person,
  role: Role,
): Promise<void> {
  const { error } = await admin
    .from("world_members")
    .upsert({ world_id: worldId, user_id: member.id, role });
  if (error !== null) {
    throw error;
  }
}

/**
 * Waits until a database broadcast reaches a client. After a cold start or a
 * reset, Realtime confirms a join before its listener on the database is up,
 * and a broadcast sent in between is lost.
 */
export async function realtimeReady(): Promise<void> {
  const owner = await person("probe-owner");
  const probe = await person("probe");
  const id = await world(owner, "Probe");
  await seat(id, probe, "player");
  await probe.client.realtime.setAuth();
  let arrived = false;
  const channel = probe.client.channel(`authz:${probe.id}`, {
    config: { private: true },
  });
  channel.on("broadcast", { event: "*" }, () => {
    arrived = true;
  });
  channel.subscribe();
  let role: Role = "player";
  await expect
    .poll(
      async () => {
        role = role === "player" ? "helper" : "player";
        await seat(id, probe, role);
        return arrived;
      },
      { timeout: 40_000, intervals: [1000] },
    )
    .toBe(true);
  await probe.client.removeAllChannels();
}

export async function signIn(
  page: Page,
  who: Person,
  url = "/",
): Promise<void> {
  await page.goto(url);
  await page.getByLabel("Email").fill(who.email);
  await page.getByLabel("Password").fill(who.password);
  await page.getByRole("button", { name: "Sign in" }).click();
}
