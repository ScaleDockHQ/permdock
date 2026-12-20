import type {
  GrantedKeySets,
  PermDock,
  Permission,
  Principal,
} from "../../src/index.ts";

import {
  allow,
  authenticated,
  definePermissions,
  definePlans,
  definePolicy,
  defineRoles,
  getPermDockSync,
  listPermissions,
  plan,
  principal,
  resource,
  role,
} from "../../src/index.ts";

const scope = "organization";
const records = Object.fromEntries(
  Array.from({ length: 39 }, (_, i) => [
    `record${i}`,
    resource({
      actions: ["read", "create", "update", "delete", "export", "archive"],
      relations: { organization: { field: "orgId", memberOf: scope } },
    }),
  ]),
);
const permissions = definePermissions({
  ...records,
  platform: resource({
    collection: Array.from({ length: 32 }, (_, i) => `manage${i}`),
  }),
  profile: resource({ actions: ["read", "update"] }),
  navigation: resource({ collection: ["stock"] }),
});
const staff = defineRoles({
  admin: { on: scope },
  member: { on: scope },
  owner: { on: scope },
  viewer: { on: scope },
  operator: {},
});
const plans = definePlans({
  restricted: {},
  stock: { default: true, excludedBy: ["restricted"] },
});
const keys = listPermissions(permissions).filter((leaf) =>
  leaf.resource.startsWith("record"),
);
const policy = definePolicy(
  { permissions, roles: staff, plans },
  {
    scopes: { organization: { key: "orgId" } },
    subject: (user: Principal) => user,
    memberVia: ["staff"],
    roles: [
      role(staff.owner, [allow(keys)]),
      role(staff.admin, [allow(keys.slice(0, 226))]),
      role(staff.member, [allow(keys.slice(0, 106))]),
      role(staff.viewer, [allow(keys.slice(0, 36))]),
      role(staff.operator, [allow(permissions.platform)]),
    ],
    grants: [
      ...[staff.owner, staff.admin, staff.member, staff.viewer].map((to) =>
        allow(permissions.navigation.stock, { to: [to, plan(plans.stock)] }),
      ),
      allow([permissions.profile.read, permissions.profile.update], {
        to: authenticated(),
        where: { userId: principal.id },
      }),
    ],
    selfData: [
      {
        permissions: [permissions.profile],
        data: (user: Principal) => ({ userId: user.id }),
      },
    ],
  },
);

/** One staff role per organisation, with an independent plan exclusion. */
export function staffListing(count: number): {
  readonly build: () => PermDock;
  readonly list: (pd: PermDock) => readonly Permission[];
  readonly sets: (pd: PermDock) => GrantedKeySets;
  readonly tenants: readonly string[];
} {
  const roles = ["admin", "member", "owner", "viewer"];
  const tenants = Array.from({ length: count }, (_, i) => `org-${i}`);
  const user: Principal = {
    id: "staff",
    tenant: "org-0",
    memberships: tenants.map((id, i) => ({
      scope,
      id,
      via: "staff",
      roles: [roles[i % roles.length] ?? "viewer"],
      plans: i % 3 === 1 ? ["restricted"] : [],
    })),
  };
  const build = () => getPermDockSync(policy, user);
  const sets = (pd: PermDock) => pd.grantedKeySets({ scope, tenants });
  const list = (pd: PermDock) =>
    pd.grantedPermissions({ scope, tenant: "org-0" });
  return { build, sets, list, tenants };
}

/**
 * Fixed work even on a slow revision: one warm-up, then the same number of full
 * calls.
 */
function medianMs(work: () => unknown, runs: number): number {
  work();
  const samples = Array.from({ length: runs }, () => {
    const start = performance.now();
    work();
    return performance.now() - start;
  });
  samples.sort((a, b) => a - b);
  return Number(samples[Math.floor(runs / 2)]?.toFixed(3));
}

// pnpm --filter permdock exec node tests/bench/permission-reads.ts
if (import.meta.main) {
  for (const [count, runs] of [
    [1, 31],
    [12, 11],
    [150, 3],
  ] as const) {
    const { build, list, sets } = staffListing(count);
    const pd = build();
    const sizes = sets(pd).sets.map((set) => set.length);
    const result = {
      count,
      runs,
      sizes,
      buildListMs: medianMs(() => list(build()), runs),
      listMs: medianMs(() => list(pd), runs),
      buildSetsMs: medianMs(() => sets(build()), runs),
      setsMs: medianMs(() => sets(pd), runs),
    };
    process.stdout.write(`${JSON.stringify(result)}\n`);
  }
}
