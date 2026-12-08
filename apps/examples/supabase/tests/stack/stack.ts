import type { SupabaseClient } from "@supabase/supabase-js";

import { createClient } from "@supabase/supabase-js";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { z } from "zod";

import type { SupabaseEnv } from "../../src/permdock.ts";

import { adminClient } from "../../src/permdock.ts";
import { Project } from "../../src/permissions.ts";

const example = new URL("../../", import.meta.url);

const Status = z.object({
  API_URL: z.string().min(1),
  PUBLISHABLE_KEY: z.string().min(1),
  SECRET_KEY: z.string().min(1),
});

/**
 * The running local stack's URL and keys, read from `supabase status`. Nothing
 * is printed.
 */
function stackEnv(): SupabaseEnv {
  const out = execFileSync(
    "pnpm",
    ["exec", "supabase", "status", "--output-format", "json"],
    { cwd: example, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] },
  );
  const parsed: unknown = JSON.parse(out.slice(out.indexOf("{")));
  // Stack mode nests the variables under `env`; the classic CLI prints them flat.
  const vars =
    typeof parsed === "object" && parsed !== null && "env" in parsed
      ? parsed.env
      : parsed;
  const found = Status.safeParse(vars);
  if (!found.success) {
    throw new Error(
      "supabase status has no API URL or keys; run pnpm supabase:start first",
    );
  }
  return {
    url: found.data.API_URL,
    publishableKey: found.data.PUBLISHABLE_KEY,
    secretKey: found.data.SECRET_KEY,
  };
}

type Outcome = { readonly error: { readonly message: string } | null };

/** Fails the test with the PostgREST message when a write fails. */
export function ok(result: Outcome): void {
  if (result.error !== null) {
    throw new Error(result.error.message);
  }
}

/** The rows of a read, parsed: an untyped client returns `any`. */
function rows<T>(
  schema: z.ZodType<T>,
  result: Outcome & { readonly data: unknown },
): T[] {
  ok(result);
  return z.array(schema).parse(result.data);
}

export type ProjectRow = z.infer<typeof Project>;
export type Org = { readonly id: string; readonly project: ProjectRow };
export type TestUser = { readonly id: string; readonly client: SupabaseClient };

const Id = z.object({ id: z.string() });
const noSession = {
  auth: { persistSession: false, autoRefreshToken: false },
} as const;

/** Ends a test run: removes what it created. */
type Cleanup = () => Promise<void>;

/**
 * The fixtures of one test file. Every organization gets the file's founder as
 * owner, because the policy keeps one owner per organization.
 */
export type Stack = {
  readonly env: SupabaseEnv;
  readonly admin: SupabaseClient;
  readonly user: (label: string) => Promise<TestUser>;
  readonly org: (name: string) => Promise<Org>;
  readonly join: (
    user: TestUser,
    org: Org,
    role: "owner" | "member" | "viewer",
  ) => Promise<void>;
  readonly cleanup: Cleanup;
};

async function signUp(
  env: SupabaseEnv,
  admin: SupabaseClient,
  label: string,
): Promise<TestUser> {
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
  const client = createClient(env.url, env.publishableKey, noSession);
  const signedIn = await client.auth.signInWithPassword({ email, password });
  if (signedIn.error !== null) {
    throw signedIn.error;
  }
  return { id: created.data.user.id, client };
}

/** An organization with one project, and no members yet. */
async function insertOrg(admin: SupabaseClient, name: string): Promise<Org> {
  const [created] = rows(
    Id,
    await admin.from("organizations").insert({ name }).select("id"),
  );
  if (created === undefined) {
    throw new Error("no organization");
  }
  const [project] = rows(
    Project,
    await admin
      .from("projects")
      .insert({ organization_id: created.id, name: `${name} project` })
      .select("id, organization_id, name"),
  );
  if (project === undefined) {
    throw new Error("no project");
  }
  return { id: created.id, project };
}

export async function openStack(): Promise<Stack> {
  const env = stackEnv();
  const admin = adminClient(env);
  const users: TestUser[] = [];
  const orgs: string[] = [];
  const user = async (label: string): Promise<TestUser> => {
    const created = await signUp(env, admin, label);
    users.push(created);
    return created;
  };
  const join = async (
    member: TestUser,
    org: Org | string,
    role: string,
  ): Promise<void> => {
    const organization_id = typeof org === "string" ? org : org.id;
    ok(
      await admin
        .from("organization_members")
        .insert({ organization_id, user_id: member.id, role }),
    );
  };
  const founder = await user("founder");
  const org = async (name: string): Promise<Org> => {
    const created = await insertOrg(admin, name);
    orgs.push(created.id);
    await join(founder, created, "owner");
    return created;
  };
  const cleanup = async (): Promise<void> => {
    // Organizations first: their owners go with them, so no owner check blocks the users.
    if (orgs.length > 0) {
      ok(await admin.from("organizations").delete().in("id", orgs));
    }
    await Promise.all(
      users.map(async (created) => {
        await admin.auth.admin.deleteUser(created.id);
      }),
    );
  };
  return { env, admin, user, org, join, cleanup };
}

/** A new token from the hook, as after sign-in or a role switch in the app. */
export async function refresh(client: SupabaseClient): Promise<void> {
  const { error } = await client.auth.refreshSession();
  if (error !== null) {
    throw error;
  }
}

/** The verified claims of a client's current session. */
export async function claimsOf(
  client: SupabaseClient,
): Promise<Record<string, unknown>> {
  const { data, error } = await client.auth.getClaims();
  if (error !== null || data === null) {
    throw error ?? new Error("no session");
  }
  return data.claims;
}

/** What RLS lets the user change: the number of rows an update touches. */
export async function rlsUpdates(
  client: SupabaseClient,
  project: ProjectRow,
): Promise<number> {
  const result = await client
    .from("projects")
    .update({ name: project.name })
    .eq("id", project.id)
    .select("id");
  return rows(Id, result).length;
}

/** The project ids RLS lets the user read. */
export async function visibleProjects(
  client: SupabaseClient,
): Promise<string[]> {
  return rows(Id, await client.from("projects").select("id")).map(
    (row) => row.id,
  );
}

/** A viewer in 40 organizations: more than the 384-byte claim budget holds. */
export async function busyUser(
  stack: Stack,
  label: string,
): Promise<{ busy: TestUser; many: Org[] }> {
  const busy = await stack.user(label);
  const many = await Promise.all(
    Array.from({ length: 40 }, async (_, index) => {
      const created = await stack.org(`${label} ${String(index)}`);
      await stack.join(busy, created, "viewer");
      return created;
    }),
  );
  await refresh(busy.client);
  return { busy, many };
}
