import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { expandMemberships } from "permdock/supabase";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Claims } from "../fixtures/hook-token-shape/hook-setup.ts";
import type { Postgres } from "./support/postgres.ts";

import {
  baseClaims,
  mint as mintFor,
  OWNER,
  seed as seedFor,
  SETUP,
  SUSPENDED,
} from "../fixtures/hook-token-shape/hook-setup.ts";
import { startPostgres } from "./support/postgres.ts";
import { generated } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/hook-token-shape");

/**
 * The length of the signed token: base64url of the header and the payload, and
 * a 64-byte signature.
 */
function tokenLength(claims: Claims): number {
  const b64 = (bytes: number): number => Math.ceil((bytes * 4) / 3);
  const header = JSON.stringify({
    alg: "ES256",
    typ: "JWT",
    kid: "k".repeat(36),
  });
  return (
    b64(Buffer.byteLength(header)) +
    1 +
    b64(Buffer.byteLength(JSON.stringify(claims))) +
    1 +
    86
  );
}

/** The kept memberships of a minted token, expanded from the compact claim. */
function keptOf(claims: Claims): { id: string }[] {
  // SAFETY: expandMemberships returns the entries as { id, ... } objects.
  return expandMemberships(claims["memberships"]) as { id: string }[];
}

const COUNTED = [
  "roles",
  "user_role",
  "memberships",
  "team_ids",
  "attrs",
  "authz_ver",
];

describe("the token the hook mints", () => {
  let db: Postgres | undefined;
  let hookSql = "";

  beforeAll(async () => {
    const [helpers, hook] = await generated(
      [
        "rls",
        "generate",
        "--target",
        "sql",
        "--schemas",
        "migrations",
        "--split",
        "helpers,hook",
        "--out",
        "{dir}/{part}.sql",
      ],
      ["helpers.sql", "hook.sql"],
      { cwd: FIXTURE },
    );
    hookSql = hook ?? "";
    db = await startPostgres([SETUP, helpers ?? "", hookSql]);
  }, 180_000);

  afterAll(async () => {
    await db?.stop();
  });

  const target = (): Postgres => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    return db;
  };

  const mint = (active: string | null): Promise<Claims> =>
    mintFor(target(), active);

  const seed = (organizations: number, roles: number): Promise<void> =>
    seedFor(target(), organizations, roles);

  it("writes the active tenant claim even when its memberships do not fit the budget", async () => {
    await seed(20, 3);
    await target().admin.query(
      hookSql.replace("budget integer := 1024;", "budget integer := 60;"),
    );
    const claims = await mint("org-0007");
    expect(claims["memberships"]).toStrictEqual([]);
    expect(claims["memberships_truncated"]).toBe(true);
    expect(claims["tenant_id"]).toBe("org-0007");
  });

  it("counts user_role and the tenant claim in the budget at every budget", async () => {
    await seed(40, 2);
    const broken: string[] = [];
    for (const budget of Array.from({ length: 80 }, (_, n) => 150 + n * 4)) {
      await target().admin.query(
        hookSql.replace(
          "budget integer := 1024;",
          `budget integer := ${String(budget)};`,
        ),
      );
      const claims = await mint("org-0003");
      expect(claims["user_role"]).toBe("platform-support");
      const bytes = Number(
        (
          await target().admin.query<{ n: string }>(
            `select (${[...COUNTED, "tenant_id"]
              .map(
                (key) =>
                  `coalesce(octet_length(($1::jsonb -> '${key}')::text), 0)`,
              )
              .join(" + ")})::text as n`,
            [JSON.stringify(claims)],
          )
        ).rows[0]?.n,
      );
      if (bytes > budget && keptOf(claims).length > 0) {
        broken.push(`${String(budget)}: ${String(bytes)}`);
      }
    }
    expect(broken).toStrictEqual([]);
  });

  it.each([
    ["every membership fits", 1024, 3, OWNER],
    ["the budget truncates the memberships", 60, 40, OWNER],
    ["the user is suspended", 1024, 3, SUSPENDED],
  ] as const)(
    "keeps every claim Supabase Auth requires when %s",
    async (_name, budget, organizations, user) => {
      await seed(organizations, 2);
      await target().admin.query(
        hookSql.replace(
          "budget integer := 1024;",
          `budget integer := ${String(budget)};`,
        ),
      );
      const before = baseClaims("org-0001");
      const result = await target().admin.query<{ event: { claims: Claims } }>(
        "select permdock.custom_access_token_hook($1::jsonb) as event",
        [JSON.stringify({ user_id: user, claims: before })],
      );
      const after = result.rows[0]?.event.claims ?? {};
      // https://supabase.com/docs/guides/auth/jwt-fields: Auth errors when the hook drops one
      const required = [
        "iss",
        "aud",
        "exp",
        "iat",
        "sub",
        "role",
        "aal",
        "session_id",
        "email",
        "phone",
        "is_anonymous",
      ];
      for (const claim of required) {
        expect({ [claim]: after[claim] }).toStrictEqual({
          [claim]: before[claim],
        });
      }
    },
  );

  it("puts the active tenant's memberships first", async () => {
    await seed(40, 2);
    await target().admin.query(hookSql);
    const claims = await mint("org-0030");
    const first = keptOf(claims)[0];
    expect(first?.id).toBe("org-0030");
  });

  it("writes the custom-role version of the active tenant", async () => {
    await seed(3, 1);
    await target().admin.query(
      "select permdock.permdock_trusted_replace_custom_role_grants('org-0002', 'organization', null, 'role-1', array['asset.read'], array[]::text[], array[]::text[])",
    );
    const claims = await mint("org-0002");
    const version = (
      await target().admin.query<{ v: string }>(
        "select permdock.custom_roles_version_for('org-0002') as v",
      )
    ).rows[0]?.v;
    expect(claims["custom_roles_ver"]).toBe(Number(version));
    expect(Number(version)).toBeGreaterThan(0);
  });

  it.each(
    [1, 12, 150, 500].flatMap((organizations) =>
      [1, 5, 20].map((roles) => [organizations, roles] as const),
    ),
  )(
    "keeps the whole token under 4 KiB at %i memberships and %i roles each",
    async (organizations, roles) => {
      await seed(organizations, roles);
      await target().admin.query(hookSql);
      const claims = await mint("org-0001");
      const length = tokenLength(claims);
      process.stdout.write(
        `TOKEN-LENGTH memberships=${String(organizations)} roles=${String(roles)} chars=${String(length)} kept=${String(keptOf(claims).length)}\n`,
      );
      expect(length).toBeLessThanOrEqual(4096);
    },
    120_000,
  );
});
