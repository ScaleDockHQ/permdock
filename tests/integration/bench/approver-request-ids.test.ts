import { PGlite } from "@electric-sql/pglite";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { allOf, anyOf, holder, manager, user as person } from "permdock";
import { authorizationProvider } from "permdock/better-supabase";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { permissions } from "../fixtures/reference-app/policy.ts";
import { run as cli } from "../src/support/cli-run.ts";
import { rlsGenerate } from "../src/support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/approver-set");

const id = (n: number) =>
  `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;

const ADMIN = id(1);
const MEMBER = id(2);
const DELEGATE = id(3);
const PLATFORM = id(4);
const NOBODY = id(5);
const USERS = { ADMIN, MEMBER, DELEGATE, PLATFORM, NOBODY };
const STAFF = 60;
const REQUESTS = 147;
const RUNS = 7;
/**
 * Rounds of the set-against-reference timing. Each round times both forms back
 * to back, in alternating order, so a slow stretch on a shared runner lands on
 * both; the minimum of each form over the rounds is compared.
 */
const PAIRED_ROUNDS = 15;

const ORG_A = id(0xb1);
const ORG_B = id(0xb2);

const SETUP = `
create role authenticated nologin;
create role anon nologin;
create role supabase_auth_admin nologin;
create schema auth;
create table auth.users (id uuid primary key, raw_app_meta_data jsonb not null default '{}');
create function auth.uid() returns uuid language sql stable as $$
  select nullif(current_setting('request.jwt.claims', true)::jsonb ->> 'sub', '')::uuid
$$;
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create table organizations (id uuid primary key, slug text not null, disabled_at timestamptz);
create table profiles (user_id uuid primary key, active_organization_id uuid, disabled_at timestamptz);
create table memberships (
  user_id uuid not null, scope text not null, scope_id uuid not null, role text not null,
  via text, expires_at timestamptz
);
create table contacts (
  id uuid primary key, organization_id uuid not null, customer_id uuid not null, user_id uuid, name text
);
create table customers (id uuid primary key, organization_id uuid not null);
create table quotes (id uuid primary key, organization_id uuid not null, customer_id uuid not null);
create table reporting_lines (user_id uuid not null, manager_id uuid, organization_id uuid not null);
`;

/**
 * An admin of A (a member of B), two members of A, a platform admin and a user
 * with no membership; staff 6 to 60 report to the member or the one before
 * them; the admin covers for the delegate everywhere, and the member covers for
 * the user with no membership in A for expenses only.
 */
const SEED = `
insert into auth.users select ('00000000-0000-4000-8000-' || lpad(to_hex(n), 12, '0'))::uuid from generate_series(1, ${STAFF}) n;
insert into profiles (user_id) select id from auth.users;
insert into organizations values ('${ORG_A}', 'a', null), ('${ORG_B}', 'b', null);
insert into memberships values
  ('${ADMIN}', 'organization', '${ORG_A}', 'admin', 'staff', null),
  ('${ADMIN}', 'organization', '${ORG_B}', 'member', 'staff', null),
  ('${MEMBER}', 'organization', '${ORG_A}', 'member', 'staff', null),
  ('${DELEGATE}', 'organization', '${ORG_A}', 'member', 'staff', null);
insert into memberships
  select ('00000000-0000-4000-8000-' || lpad(to_hex(n), 12, '0'))::uuid, 'organization',
    case when n % 7 = 0 then '${ORG_B}'::uuid else '${ORG_A}'::uuid end, 'member', 'staff', null
  from generate_series(6, ${STAFF}) n;
insert into permdock.user_roles values ('${PLATFORM}', 'platform-admin');
insert into reporting_lines values ('${MEMBER}', '${ADMIN}', '${ORG_A}');
insert into reporting_lines
  select ('00000000-0000-4000-8000-' || lpad(to_hex(n), 12, '0'))::uuid,
    case when n % 3 = 0 then '${MEMBER}'::uuid
      else ('00000000-0000-4000-8000-' || lpad(to_hex(greatest(n - 1, 6)), 12, '0'))::uuid end,
    '${ORG_A}'
  from generate_series(7, ${STAFF}) n;
insert into permdock.approval_delegations (delegator, delegate, tenant, resources, "from", "until") values
  ('${ADMIN}', '${DELEGATE}', null, null, now() - interval '1 day', now() + interval '1 day'),
  ('${MEMBER}', '${NOBODY}', '${ORG_A}', array['expense'], now() - interval '1 day', now() + interval '1 day'),
  ('${MEMBER}', '${DELEGATE}', null, null, now() - interval '2 days', now() - interval '1 day');
create table requests (n integer primary key, id text not null, kind text, tenant uuid, requester uuid, approvers jsonb);
`;

const KINDS = [
  "expense.submit",
  "expense.submit",
  "expense.submit",
  "job.update",
  "quote.send",
  "invoice",
  ".odd",
  null,
];

const STEPS = [
  { manager: true, permission: "customers.update", required: 1 },
  { users: [MEMBER], required: 1 },
  { permission: "quotes.update" },
  null,
  { manager: true, required: 1 },
  { permission: "organizations.update", users: "not a list" },
];

function requestRows(): string {
  const rows: string[] = [];
  for (let n = 0; n < REQUESTS; n += 1) {
    const kind = KINDS[n % KINDS.length];
    const tenant =
      n % 11 === 0 ? "null" : n % 5 === 0 ? `'${ORG_B}'` : `'${ORG_A}'`;
    const requester = n % 13 === 0 ? ADMIN : id(6 + (n % 55));
    const step = STEPS[n % STEPS.length];
    rows.push(
      `(${String(n)}, 'r${String(n)}', ${kind === null ? "null" : `'${kind}'`}, ${tenant}, '${requester}', ${step === null ? "null" : `'${JSON.stringify(step)}'::jsonb`})`,
    );
  }
  return `insert into requests values ${rows.join(",\n")};\nanalyze;`;
}

/** better-supabase's kind map: the provider's `approvers` option. */
const KIND_APPROVERS: Readonly<Record<string, unknown>> = {
  "job.update": { kind: "permission", permission: "organizations.update" },
  "quote.send": {
    kind: "any-of",
    of: [
      { kind: "manager", levels: 2 },
      { kind: "user", id: id(9) },
    ],
  },
  invoice: [
    { kind: "permission", permission: "customers.read" },
    { kind: "manager" },
  ],
  ".odd": { kind: "user", id: ADMIN },
};

const json = (value: unknown) =>
  `'${JSON.stringify(value).replaceAll("'", "''")}'::jsonb`;

function resourceOf(kind: string): string {
  const dot = kind.indexOf(".");
  return dot <= 0 ? kind : kind.slice(0, dot);
}

/** The provider's `isApprover` template, filled per request row `r`. */
function perRequest(
  kinds: Readonly<Record<string, unknown>>,
  current: boolean,
) {
  const passed = current ? ", r.approvers" : "";
  const branches = Object.entries(kinds).map(
    ([kind, approvers]) =>
      `when '${kind}' then permdock.permdock_is_approver(${json(approvers)}, (r.tenant)::text, (r.requester)::text, '${resourceOf(kind)}'${passed})`,
  );
  const otherwise = current
    ? `permdock.permdock_is_approver(null::jsonb, (r.tenant)::text, (r.requester)::text, split_part(r.kind, '.', 1)${passed})`
    : "false";
  const check =
    branches.length === 0
      ? otherwise
      : `case r.kind ${branches.join(" ")} else ${otherwise} end`;
  return (limit: number) =>
    `select r.id from (select * from requests order by n limit ${String(limit)}) r where coalesce(${check}, false) order by r.n`;
}

/** The same decision, with every request passed to the set form at once. */
function asSet(kinds: Readonly<Record<string, unknown>>, current: boolean) {
  return (limit: number) => `select r.id
from (select * from requests order by n limit ${String(limit)}) r
where r.id in (select permdock.permdock_approver_request_ids(
  (select jsonb_agg(jsonb_build_object('id', x.id, 'kind', x.kind, 'tenant', x.tenant, 'requester', x.requester, 'approvers', x.approvers))
    from (select * from requests order by n limit ${String(limit)}) x),
  ${json(kinds)},
  ${String(current)}
))
order by r.n`;
}

const SHAPES = [
  ["reference app: requestApprovers only", {}, true],
  ["approvers by kind with requestApprovers", KIND_APPROVERS, true],
  ["approvers by kind", KIND_APPROVERS, false],
] as const;

describe("permdock_approver_request_ids", () => {
  const dir = mkdtempSync(join(tmpdir(), "permdock-approver-set-"));
  let lite: PGlite | undefined;

  beforeAll(async () => {
    const out = join(dir, "rls.sql");
    const result = await rlsGenerate(
      ["--target", "sql", "--rbac", "supabase", "--out", out],
      { cwd: FIXTURE },
    );
    if (result.code !== 0) {
      throw new Error(`rls generate: ${result.stdout}${result.stderr}`);
    }
    lite = new PGlite();
    await lite.exec(SETUP);
    await lite.exec(readFileSync(out, "utf8"));
    await lite.exec(SEED);
    await lite.exec(requestRows());
    for (const argv of [
      ["supabase", "inspect", "--out", join(dir, "manifest.json")],
      ["catalog", "--out", join(dir, "catalog.json")],
    ]) {
      const step = await cli(argv, { cwd: FIXTURE });
      if (step.code !== 0) {
        throw new Error(`${argv.join(" ")}: ${step.stdout}${step.stderr}`);
      }
    }
  }, 120_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await lite?.close();
  });

  async function best(
    user: string,
    sql: string,
  ): Promise<{ ms: number; ids: string[] }> {
    if (lite === undefined) {
      throw new Error("PermDock: PGlite did not start");
    }
    await lite.query("select set_config('request.jwt.claims', $1, false)", [
      JSON.stringify({ sub: user, role: "authenticated" }),
    ]);
    let ms = Number.POSITIVE_INFINITY;
    let ids: string[] = [];
    for (let run = 0; run < RUNS; run += 1) {
      const start = performance.now();
      const result = await lite.query<{ id: string }>(sql);
      ms = Math.min(ms, performance.now() - start);
      ids = result.rows.map((row) => row.id);
    }
    return { ms, ids };
  }

  /** The fastest of `PAIRED_ROUNDS` interleaved runs of `set` and `reference`. */
  async function paired(
    user: string,
    set: string,
    reference: string,
  ): Promise<{ set: number; reference: number }> {
    if (lite === undefined) {
      throw new Error("PermDock: PGlite did not start");
    }
    const db = lite;
    await db.query("select set_config('request.jwt.claims', $1, false)", [
      JSON.stringify({ sub: user, role: "authenticated" }),
    ]);
    const time = async (sql: string): Promise<number> => {
      const start = performance.now();
      await db.query(sql);
      return performance.now() - start;
    };
    let fastestSet = Number.POSITIVE_INFINITY;
    let fastestReference = Number.POSITIVE_INFINITY;
    for (let round = 0; round < PAIRED_ROUNDS; round += 1) {
      const setFirst = round % 2 === 0;
      const first = await time(setFirst ? set : reference);
      const second = await time(setFirst ? reference : set);
      fastestSet = Math.min(fastestSet, setFirst ? first : second);
      fastestReference = Math.min(fastestReference, setFirst ? second : first);
    }
    return { set: fastestSet, reference: fastestReference };
  }

  for (const [label, kinds, current] of SHAPES) {
    it(`answers as permdock_is_approver per request for every user (${label})`, async () => {
      const decided: Record<string, number> = {};
      for (const [name, user] of Object.entries(USERS)) {
        const reference = await best(
          user,
          perRequest(kinds, current)(REQUESTS),
        );
        const set = await best(user, asSet(kinds, current)(REQUESTS));
        expect({ name, ids: set.ids }).toStrictEqual({
          name,
          ids: reference.ids,
        });
        decided[name] = set.ids.length;
      }
      expect(decided["NOBODY"]).toBe(0);
      expect(
        Object.values(decided).filter((count) => count > 0).length,
      ).toBeGreaterThanOrEqual(3);
    });
  }

  it("refuses everything without a signed-in user or with no requests", async () => {
    if (lite === undefined) {
      throw new Error("PermDock: PGlite did not start");
    }
    await lite.query("select set_config('request.jwt.claims', '', false)");
    const anonymous = await lite.query(
      `select * from permdock.permdock_approver_request_ids(${json([{ id: "r", kind: ".odd", tenant: null }])}, ${json(KIND_APPROVERS)}, true)`,
    );
    expect(anonymous.rows).toHaveLength(0);
    const empty = await best(
      ADMIN,
      "select * from permdock.permdock_approver_request_ids('[]'::jsonb, '{}'::jsonb, true) as t(id)",
    );
    expect(empty.ids).toHaveLength(0);
    const scalar = await best(
      ADMIN,
      `select * from permdock.permdock_approver_request_ids('{"id": "r"}'::jsonb, ${json(KIND_APPROVERS)}) as t(id)`,
    );
    expect(scalar.ids).toHaveLength(0);
  });

  it("raises past 5000 requests and matches no kind named by an empty key", async () => {
    if (lite === undefined) {
      throw new Error("PermDock: PGlite did not start");
    }
    await lite.query("select set_config('request.jwt.claims', $1, false)", [
      JSON.stringify({ sub: ADMIN, role: "authenticated" }),
    ]);
    const many = (count: number) =>
      `select * from permdock.permdock_approver_request_ids((select jsonb_agg(jsonb_build_object('id', 'r' || n, 'kind', 'x')) from generate_series(1, ${String(count)}) n), ${json({ x: { kind: "user", id: ADMIN } })})`;
    expect((await lite.query(many(5000))).rows).toHaveLength(5000);
    await expect(lite.query(many(5001))).rejects.toThrow(
      /takes at most 5000 requests, got 5001/u,
    );
    const empty = await lite.query(
      `select * from permdock.permdock_approver_request_ids(${json([{ id: "r", kind: "" }])}, ${json({ "": { kind: "user", id: ADMIN } })})`,
    );
    expect(empty.rows).toHaveLength(0);
  });

  it(`is faster for ${String(REQUESTS)} requests and costs about the same for one`, async () => {
    const [, kinds, current] = SHAPES[0];
    for (const user of Object.values(USERS)) {
      const many = await paired(
        user,
        asSet(kinds, current)(REQUESTS),
        perRequest(kinds, current)(REQUESTS),
      );
      const one = await paired(
        user,
        asSet(kinds, current)(1),
        perRequest(kinds, current)(1),
      );
      // Interleaved, the set form measured 3.15 to 7.61 times faster over 200
      // samples on a loaded 18-core machine; two blocks of 7 runs dipped to
      // 1.03 there, and to 1.98 on CI.
      expect(many.set).toBeLessThan(many.reference / 2);
      // One request: set at most 1.5 times the reference plus 0.5 ms; the
      // largest excess over 1.5 times measured interleaved was 0.22 ms.
      expect(one.set).toBeLessThan(one.reference * 1.5 + 0.5);
    }
  });

  /**
   * better-supabase's placeholder fill: every `{name}` replaced, as
   * `fillTemplate` does.
   */
  function fill(template: string, values: Readonly<Record<string, string>>) {
    return template.replaceAll(/\{(\w+)\}/gu, (match, name: string) => {
      const value = values[name];
      if (value === undefined) {
        throw new TypeError(`${match} is not a placeholder here`);
      }
      return value;
    });
  }

  const PROVIDER_SHAPES = [
    ["requestApprovers only", undefined, true],
    [
      "approvers by kind with requestApprovers",
      {
        "job.update": holder(permissions.organizations.update),
        "quote.send": anyOf(manager({ levels: 2 }), person(id(9))),
        invoice: allOf(holder(permissions.customers.read), manager()),
        ".odd": person(ADMIN),
      },
      true,
    ],
    [
      "approvers by kind",
      {
        "job.update": holder(permissions.organizations.update),
        "quote.send": anyOf(manager({ levels: 2 }), person(id(9))),
      },
      false,
    ],
  ] as const;

  for (const [label, approvers, requestApprovers] of PROVIDER_SHAPES) {
    it(`answers isApproverMany as isApprover per request from authorizationProvider (${label})`, async () => {
      const provider = authorizationProvider({
        manifest: readFileSync(join(dir, "manifest.json"), "utf8"),
        catalog: readFileSync(join(dir, "catalog.json"), "utf8"),
        ...(approvers === undefined ? {} : { approvers }),
        requestApprovers,
        isApproverMany: true,
      });
      const { isApprover } = provider.functions;
      const isApproverMany: unknown = Reflect.get(
        provider.functions,
        "isApproverMany",
      );
      if (isApprover === undefined || typeof isApproverMany !== "string") {
        throw new Error(`no templates: ${JSON.stringify(provider.problems)}`);
      }
      const rows = `(select * from requests order by n limit ${String(REQUESTS)})`;
      const perRow = `select r.id from ${rows} r where coalesce(${fill(
        isApprover,
        {
          kind: "r.kind",
          subject: "r.id",
          tenant: "r.tenant",
          requester: "r.requester",
          approvers: "r.approvers",
          scope: "'organization'",
        },
      )}, false) order by r.n`;
      const requests = `(select jsonb_agg(jsonb_build_object('id', x.id, 'kind', x.kind, 'subject', x.id, 'tenant', x.tenant, 'requester', x.requester, 'approvers', x.approvers)) from ${rows} x)`;
      const set = `select r.id from ${rows} r where r.id in (select m.id from ${fill(isApproverMany, { requests, scope: "'organization'" })} as m(id)) order by r.n`;
      let granted = 0;
      for (const [name, sub] of Object.entries(USERS)) {
        const reference = await best(sub, perRow);
        const many = await best(sub, set);
        expect({ name, ids: many.ids }).toStrictEqual({
          name,
          ids: reference.ids,
        });
        granted += many.ids.length;
      }
      expect(granted).toBeGreaterThan(0);
    });
  }
});
