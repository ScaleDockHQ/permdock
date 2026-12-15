import { createLocalJWKSet, jwtVerify } from "jose";
import { describe, expect, it } from "vitest";

import type { SaasScenario } from "../../../src/testing/saas/index.ts";

import {
  getPermDockSync,
  fromSnapshot,
  memoryCustomRoleSource,
  limits,
  memoryLimitStore,
  parseSnapshot,
  whoCan,
} from "../../../src/index.ts";
import {
  saasCustomRoles,
  saasFolderScenarios,
  saasLimitStore,
  saasPermissions,
  saasPolicy,
  saasPrincipal,
  saasRelations,
  saasScenarioOptions,
  saasScenarios,
  saasSchemaSql,
  saasSeed,
  saasSeedSql,
  saasUser,
  saasUsers,
  signSaasToken,
} from "../../../src/testing/saas/index.ts";
import { reasonOf } from "../../fixtures/decisions.ts";

async function instanceFor(user: string, tenant: string | undefined) {
  return getPermDockSync(saasPolicy, saasPrincipal(user, tenant), {
    ...(tenant === undefined ? {} : { tenant }),
    customRoles: memoryCustomRoleSource(saasCustomRoles),
    limits: limits(memoryLimitStore()),
    relations: saasRelations(),
  });
}

async function scenarioInstance(scenario: SaasScenario) {
  return getPermDockSync(
    saasPolicy,
    saasUser(scenario),
    saasScenarioOptions(scenario),
  );
}

async function checkServer(scenario: SaasScenario): Promise<void> {
  const permdock = await scenarioInstance(scenario);
  // SAFETY: each saas scenario pairs a saasPermissions leaf with a row of its resource.
  const decision = permdock.decide(
    // SAFETY: each scenario pairs its permission with a row of that resource.
    scenario.permission as never,
    // SAFETY: as above; the row matches the permission's resource.
    scenario.row as never,
  );
  expect(decision.outcome).toBe(scenario.expected.outcome);
  if (scenario.expected.reason !== undefined && decision.outcome === "denied") {
    expect(decision.denials.map((denial) => denial.reason)).toContain(
      scenario.expected.reason,
    );
  }
}

async function checkClient(scenario: SaasScenario): Promise<void> {
  const permdock = await scenarioInstance(scenario);
  const client = fromSnapshot(
    parseSnapshot(JSON.stringify(permdock.snapshot())),
  );
  const outcome = scenario.clientOutcome ?? scenario.expected.outcome;
  // SAFETY: each saas scenario pairs a saasPermissions leaf with a row of its resource.
  // SAFETY: each scenario pairs its permission with a row of that resource.
  expect(client.can(scenario.permission as never, scenario.row as never)).toBe(
    outcome === "granted",
  );
}

describe("saas scenarios", () => {
  for (const scenario of saasScenarios) {
    const server = `server: ${scenario.name}`;

    it(server, () => checkServer(scenario));

    if (scenario.client !== false) {
      const client = `client: ${scenario.name}`;

      it(client, () => checkClient(scenario));
    }
  }
});

describe("saas scenario helpers", () => {
  const input = {
    key: "apiKey.create",
    subjectId: "alice",
    count: 5,
    per: 86_400,
    tenant: "acme",
  };

  it("primes each subject and tenant once with the used units", async () => {
    const store = saasLimitStore(3);
    expect(store.remaining(input)).toStrictEqual({ remaining: 2 });
    expect(await store.consume(input)).toStrictEqual({ remaining: 1 });
    expect(store.remaining({ ...input, tenant: "globex" })).toStrictEqual({
      remaining: 2,
    });
    expect(saasLimitStore().remaining(input)).toStrictEqual({ remaining: 5 });
  });

  it("builds a principal, or a subject when an actor or delegation is set", () => {
    const base = saasScenarios[0];
    if (base === undefined) {
      throw new Error("no saas scenarios");
    }
    const delegation = { scopes: ["project:read"] };
    expect({
      plain: saasUser({ ...base, user: "bob", tenant: "acme" }),
      delegated: saasUser({ ...base, user: "bob", tenant: "acme", delegation }),
      options: Object.keys(
        saasScenarioOptions({
          name: base.name,
          user: "bob",
          permission: base.permission,
          expected: base.expected,
        }),
      ),
    }).toStrictEqual({
      plain: saasPrincipal("bob", "acme"),
      delegated: {
        principal: saasPrincipal("bob", "acme"),
        context: {},
        delegation,
      },
      options: ["customRoles", "limits", "relations"],
    });
  });
});

describe("saas folder tree", () => {
  for (const scenario of saasFolderScenarios) {
    it(`server: ${scenario.name}`, () => checkServer(scenario));

    it(`client: ${scenario.name}`, () => checkClient(scenario));
  }

  it("lists who reads a folder and how", async () => {
    const permdock = await instanceFor("carol", "acme");
    const result = await whoCan(
      permdock,
      saasPermissions.folder.read,
      saasSeed.folders.find((folder) => folder.id === "platform"),
    );
    expect(result.holders.map((holder) => holder.principal.id)).toContain(
      "bob",
    );
    expect(result.holders.map((holder) => holder.principal.id)).not.toContain(
      "hank",
    );
    expect(result.complete).toBe(false);
  });
});

describe("saas seed", () => {
  it("lists every user once, including one without memberships", () => {
    expect(new Set(saasUsers).size).toBe(saasUsers.length);
    expect(saasUsers).toContain("mallory");
  });

  it("keeps every row inside a seeded org", () => {
    const orgs = new Set(saasSeed.orgs.map((org) => org.id));
    for (const row of [
      ...saasSeed.projects,
      ...saasSeed.docs,
      ...saasSeed.folders,
    ]) {
      expect(orgs.has(row.orgId)).toBe(true);
    }
  });

  it("validates rows at the boundary", async () => {
    const permdock = await instanceFor("alice", "acme");
    // SAFETY: deliberately incomplete project row to exercise boundary validation.
    const decision = permdock.decide(
      saasPermissions.project.update,
      { id: "p1", orgId: "acme" } as never,
      { trusted: false },
    );
    expect(reasonOf(decision)).toBe("validation");
  });

  it("emits schema and seed SQL without service_role", () => {
    const sql = `${saasSchemaSql}\n${saasSeedSql()}`;
    expect(sql).not.toMatch(/service_role/iu);
    expect(sql).toContain(`('p4', 'acme', 'bob', 'Old tunnel', true)`);
    expect(saasSeedSql({ ...saasSeed, members: [], docs: [] })).not.toContain(
      "org_member",
    );
  });
});

describe("saas tokens", () => {
  it("signs an ES256 token jose verifies against the published JWKS", async () => {
    const token = await signSaasToken("alice", {
      now: { epochMilliseconds: 1_900_000_000_000 },
    });
    const { payload, protectedHeader } = await jwtVerify(
      token,
      createLocalJWKSet({
        keys: [
          {
            kty: "EC",
            crv: "P-256",
            x: "p5Q0wX-3-mOBqOcCTP-RHesn80ydMMNOpr_YNY6uE1I",
            y: "Tr8Bo2w8QPJ1l0BfNLOEUsSz2VVJGx8AWMOika2yUeA",
            kid: "e2e",
          },
        ],
      }),
      {
        issuer: "https://saas.permdock.test",
        audience: "permdock-saas",
        currentDate: new Date(1_900_000_100_000),
      },
    );
    expect(protectedHeader).toStrictEqual({
      alg: "ES256",
      kid: "e2e",
      typ: "at+jwt",
    });
    expect(payload.sub).toBe("alice");
    expect(payload["memberships"]).toStrictEqual([
      { scope: "tenant", id: "acme", roles: ["admin"] },
      { scope: "tenant", id: "globex", roles: ["viewer"] },
    ]);
    const bare = await signSaasToken("bob", { memberships: false });
    expect(bare.split(".")).toHaveLength(3);
  });
});
