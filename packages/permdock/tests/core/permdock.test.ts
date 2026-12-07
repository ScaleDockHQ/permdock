import { describe, expect, it } from "vitest";

import type { Instant } from "../../src/core/time.ts";

import { opaque } from "../../src/conditions/opaque.ts";
import { principal } from "../../src/conditions/refs.ts";
import { sqlFunction } from "../../src/conditions/sql-function.ts";
import {
  PermDockApprovalRequiredError,
  PermDockDeniedError,
} from "../../src/core/errors.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { memoryCustomRoleSource } from "../../src/core/memory-sources.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { memoryDecisionSink } from "../../src/core/sink.ts";
import { expandSnapshot } from "../../src/core/snapshot-compact.ts";
import { parseSnapshot } from "../../src/core/snapshot.ts";
import { isDecisionEvent } from "../fixtures/decisions.ts";
import {
  adminUser,
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";
import { unsigned } from "../fixtures/snapshots.ts";

const at = (seconds: number): Instant => ({
  epochMilliseconds: seconds * 1000,
});

async function permdockFor(
  user: Parameters<typeof getPermDockSync>[1],
  options?: Parameters<typeof getPermDockSync>[2],
) {
  return getPermDockSync(policy, user, options);
}

describe(getPermDockSync, () => {
  it("is synchronous for the quick-start policy", async () => {
    const permdock = getPermDockSync(policy, memberUser);
    expect(permdock).not.toBeInstanceOf(Promise);
    expect(permdock.can(permissions.post.read, ownPost)).toBe(true);
    expect(permdock.can(permissions.post.create)).toBe(true);
    expect(permdock.can(permissions.post.update, ownPost)).toBe(true);
    expect(permdock.can(permissions.post.update, otherPost)).toBe(false);
    expect(permdock.can(permissions.post.publish, ownPost)).toBe(false);
    const deniedPublish = permdock.decide(permissions.post.publish, ownPost);
    expect(deniedPublish.outcome).toBe("denied");
    if (deniedPublish.outcome === "denied") {
      expect(deniedPublish.alternatives.length).toBeGreaterThan(0);
    }
    expect(permdock.where(permissions.post.publish).condition).toBeDefined();
  });

  it("grants admin publish unless already published", async () => {
    const permdock = await permdockFor(adminUser);
    expect(permdock.can(permissions.post.publish, ownPost)).toBe(true);
    expect(permdock.can(permissions.post.publish, otherPost)).toBe(false);
    const portable = permdock.where(permissions.post.publish);
    expect(portable.condition).toStrictEqual({
      op: "not",
      condition: { op: "eq", field: "published", value: true },
    });
    expect(permdock.can(permissions.post.delete, otherPost)).toBe(true);
    expect(permdock.decide(permissions.post.delete, ownPost).outcome).toBe(
      "granted",
    );
  });

  it("returns approval-required for the member delete grant", async () => {
    const permdock = await permdockFor(memberUser);
    const decision = permdock.decide(permissions.post.delete, ownPost);
    expect(decision.outcome).toBe("approval-required");
    if (decision.outcome === "approval-required") {
      expect(decision.token).toMatch(/^sha-256:[\w-]{43}$/u);
    }
    expect(() => permdock.assert(permissions.post.delete, ownPost)).toThrow(
      PermDockApprovalRequiredError,
    );
  });

  it("returns approval-required when approval.by is set", async () => {
    const filing = definePermissions({
      filing: resource({ actions: ["pay"] }),
    });
    const payPolicy = definePolicy(filing, {
      roles: [
        role("clerk", [
          allow(filing.filing.pay, {
            approval: { by: "admin", mode: "authorize" },
          }),
        ]),
      ],
      subject: () => ({ id: "u_1", roles: ["clerk"] }),
    });
    const permdock = getPermDockSync(payPolicy, { id: "u_1" });
    const decision = permdock.decide(filing.filing.pay, undefined);
    expect(decision.outcome).toBe("approval-required");
    if (decision.outcome === "approval-required") {
      expect(decision.grant.approval).toStrictEqual({
        by: { kind: "role", role: "admin", scope: "global" },
      });
    }
    expect(permdock.can(filing.filing.pay, undefined)).toBe(false);
  });

  it("denies anonymous and unknown roles", async () => {
    const anonymous = await permdockFor(null);
    expect(anonymous.can(permissions.post.read, ownPost)).toBe(false);
    const decision = anonymous.decide(permissions.post.read, ownPost);
    expect(decision.outcome).toBe("denied");
    if (decision.outcome === "denied") {
      expect(decision.denials[0]?.reason).toBe("anonymous");
    }
    const unknown = await permdockFor({
      id: "u3",
      orgId: "o1",
      roles: ["ghost"],
    });
    expect(unknown.decide(permissions.post.read, ownPost).outcome).toBe(
      "denied",
    );
  });

  it("filters rows and emits one event with counts", async () => {
    const sink = memoryDecisionSink();
    const permdock = await permdockFor(memberUser, { sink });
    const rows = permdock.filter(permissions.post.update, [ownPost, otherPost]);
    expect(rows).toStrictEqual([ownPost]);
    expect(sink.events()).toHaveLength(1);
    const event = sink.events().find(isDecisionEvent);
    expect(event?.counts).toStrictEqual({
      granted: 1,
      denied: 1,
      approvalRequired: 0,
    });
  });

  it("simulates a batch and a preview instance", async () => {
    const permdock = await permdockFor(memberUser);
    const batch = permdock.simulate([
      [permissions.post.update, ownPost],
      [permissions.post.publish, ownPost],
    ]);
    expect(Array.isArray(batch)).toBe(true);
    if (Array.isArray(batch)) {
      expect(batch.map((item) => item.outcome)).toStrictEqual([
        "granted",
        "denied",
      ]);
    }
    const preview = permdock.simulate({ roles: ["admin"] });
    if (Array.isArray(preview)) {
      throw new TypeError("expected instance");
    }
    expect(preview.can(permissions.post.publish, ownPost)).toBe(true);
    const snapshot = preview.snapshot();
    if (snapshot instanceof Promise) {
      throw new TypeError("expected json snapshot");
    }
    expect(snapshot.simulated).toBe(true);
  });

  it("builds a snapshot and parses it", async () => {
    const permdock = await permdockFor(memberUser);
    const snapshot = permdock.snapshot({ include: [permissions.post] });
    if (snapshot instanceof Promise) {
      throw new TypeError("expected json snapshot");
    }
    expect(snapshot.v).toBe(3);
    expect(
      snapshot.grants.every(([permission]) => permission.startsWith("post")),
    ).toBe(true);
    expect(parseSnapshot(JSON.stringify(snapshot)).v).toBe(3);
  });

  it("signs snapshots when a signer is passed", async () => {
    const permdock = await permdockFor(memberUser);
    const signed = permdock.snapshot({
      signer: {
        async sign(payload, options) {
          expect(options.typ).toBe("vnd.permdock.snapshot+jwt");
          expect("snapshot" in payload).toBe(true);
          return "signed.jws";
        },
      },
    });
    expect(await signed).toBe("signed.jws");
    const plain = permdock.snapshot();
    expect(plain.v).toBe(3);
    const client = fromSnapshot(plain);
    expect(client.snapshot()).toBe(plain);
    expect(
      await client.snapshot({
        signer: { sign: async () => "client.jws" },
        audience: "app",
      }),
    ).toBe("client.jws");
  });

  it("intersects GNAP access with principal grants", async () => {
    const covered = getPermDockSync(policy, {
      principal: { id: "u1", roles: ["admin"] },
      context: {},
      delegation: {
        access: [
          {
            type: "https://api.example.com/resources/post",
            actions: ["read", "publish"],
            identifier: "p1",
          },
        ],
      },
    });
    expect(covered.can(permissions.post.read, ownPost)).toBe(true);
    expect(covered.can(permissions.post.publish, ownPost)).toBe(true);
    const update = covered.decide(permissions.post.update, ownPost);
    expect(update.outcome).toBe("denied");
    if (update.outcome === "denied") {
      expect(update.denials[0]?.reason).toBe("not-delegated");
    }
    const other = covered.decide(permissions.post.read, {
      ...ownPost,
      id: "p9",
    });
    expect(other.outcome).toBe("denied");
    if (other.outcome === "denied") {
      expect(other.denials[0]?.reason).toBe("not-delegated");
    }
    const stringRef = getPermDockSync(policy, {
      principal: { id: "u1", roles: ["admin"] },
      context: {},
      delegation: { access: ["post:read"] },
    });
    expect(stringRef.can(permissions.post.read, ownPost)).toBe(true);
    expect(stringRef.can(permissions.post.publish, ownPost)).toBe(false);
    const emptyAccess = getPermDockSync(policy, {
      principal: { id: "u1", roles: ["admin"] },
      context: {},
      delegation: { access: [] },
    });
    const denied = emptyAccess.decide(permissions.post.read, ownPost);
    expect(denied.outcome).toBe("denied");
    if (denied.outcome === "denied") {
      expect(denied.denials[0]?.reason).toBe("no-delegation");
    }
  });

  it("intersects delegation scopes", async () => {
    const permdock = getPermDockSync(policy, {
      principal: { id: "u1", roles: ["admin"] },
      context: {},
      delegation: { scopes: ["post:read"] },
    });
    expect(permdock.can(permissions.post.read, ownPost)).toBe(true);
    const denied = permdock.decide(permissions.post.publish, ownPost);
    expect(denied.outcome).toBe("denied");
    if (denied.outcome === "denied") {
      expect(denied.denials[0]?.reason).toBe("not-delegated");
    }
  });

  it("denies an actor that arrives with no delegation", async () => {
    const agent = { id: "agent-1", kind: "ai-sdk" };
    for (const delegation of [undefined, {}]) {
      const permdock = getPermDockSync(policy, {
        principal: { id: "u1", roles: ["admin"] },
        context: {},
        actor: agent,
        ...(delegation === undefined ? {} : { delegation }),
      });
      const denied = permdock.decide(permissions.post.read, ownPost);
      expect(denied.outcome).toBe("denied");
      if (denied.outcome === "denied") {
        expect(denied.denials[0]?.reason).toBe("no-delegation");
      }
      expect(unsigned(permdock.snapshot()).grants.length).toBeGreaterThan(0);
      expect(
        fromSnapshot(unsigned(permdock.snapshot())).can(
          permissions.post.read,
          ownPost,
        ),
      ).toBe(false);
    }
    const human = getPermDockSync(policy, {
      principal: { id: "u1", roles: ["admin"] },
      context: {},
    });
    expect(human.can(permissions.post.read, ownPost)).toBe(true);
  });

  it("binds an authorization details identifier to one resource", async () => {
    const permdock = getPermDockSync(policy, {
      principal: { id: "u1", roles: ["admin"] },
      context: {},
      delegation: {
        authorizationDetails: [
          { type: "post", actions: ["read"], identifier: ownPost.id },
        ],
      },
    });
    expect(permdock.can(permissions.post.read, ownPost)).toBe(true);
    const other = permdock.decide(permissions.post.read, {
      ...ownPost,
      id: "p9",
    });
    expect(other.outcome).toBe("denied");
    if (other.outcome === "denied") {
      expect(other.denials[0]?.reason).toBe("not-delegated");
    }
    expect(permdock.can(permissions.post.list)).toBe(false);
  });

  it("treats a thenable closure as closure-error", async () => {
    const closurePolicy = definePolicy(permissions, {
      roles: [
        role("member", [
          allow(
            permissions.post.read,
            // SAFETY: a deliberately thenable closure, to exercise the closure-error deny.
            () => Promise.resolve(true) as unknown as boolean,
          ),
        ]),
      ],
      subject: () => ({ id: "u1", roles: ["member"] }),
    });
    const permdock = getPermDockSync(closurePolicy, memberUser);
    const errors: unknown[] = [];
    permdock.on("error", (error) => {
      errors.push(error);
    });
    const decision = permdock.decide(permissions.post.read, ownPost);
    expect(decision.outcome).toBe("denied");
    if (decision.outcome === "denied") {
      expect(decision.denials[0]?.reason).toBe("closure-error");
    }
    expect(errors.length).toBeGreaterThan(0);
  });

  it("does not match a collection check grant without a body", async () => {
    const checked = definePolicy(permissions, {
      roles: [
        role("member", [
          allow(permissions.post.create, { check: { authorId: principal.id } }),
        ]),
      ],
      subject: () => ({ id: "u1", roles: ["member"] }),
    });
    const permdock = getPermDockSync(checked, memberUser);
    expect(permdock.can(permissions.post.create)).toBe(false);
    expect(
      permdock.can(permissions.post.create, { ...ownPost, authorId: "u1" }),
    ).toBe(true);
  });

  it("bounds custom roles by the tenant ceiling", async () => {
    const permdock = getPermDockSync(
      policy,
      { id: "u4", orgId: "o1", roles: ["staff"] },
      {
        customRoles: memoryCustomRoleSource([
          { tenant: "unused", name: "staff", includes: ["member"] },
        ]),
      },
    );
    expect(permdock.can(permissions.post.read, ownPost)).toBe(false);
    const withMembership = getPermDockSync(
      policy,
      {
        principal: {
          id: "u4",
          roles: ["staff"],
          memberships: [{ scope: "tenant", id: "o1", roles: ["staff"] }],
        },
        context: {},
      },
      {
        tenant: "o1",
        customRoles: memoryCustomRoleSource([
          { tenant: "o1", name: "staff", includes: ["member"] },
        ]),
      },
    );
    // `member` is a global, non-assignable role: outside every tenant ceiling.
    expect(withMembership.can(permissions.post.read, ownPost)).toBe(false);
  });

  it("throws PermDockDeniedError from assert", async () => {
    const permdock = await permdockFor(memberUser);
    expect(() => permdock.assert(permissions.post.publish, ownPost)).toThrow(
      PermDockDeniedError,
    );
  });

  it("returns where AST and marks closures partial", async () => {
    const permdock = await permdockFor(memberUser);
    const portable = permdock.where(permissions.post.update);
    expect(portable.partial).toBe(false);
    expect(
      portable.condition.op === "eq" || portable.condition.op === "and",
    ).toBe(true);
  });

  it("opaque conditions deny with opaque-condition", async () => {
    const opaquePolicy = definePolicy(permissions, {
      roles: [
        role("member", [
          allow(permissions.post.read, {
            where: opaque({ sql: "1=1", fingerprint: "x" }),
          }),
        ]),
      ],
      subject: () => ({ id: "u1", roles: ["member"] }),
    });
    const permdock = getPermDockSync(opaquePolicy, memberUser);
    const decision = permdock.decide(permissions.post.read, ownPost);
    expect(decision.outcome).toBe("denied");
    if (decision.outcome === "denied") {
      expect(decision.denials[0]?.reason).toBe("opaque-condition");
    }
  });

  it("sqlFunction grants evaluate and snapshot through the twin", async () => {
    const fnPolicy = definePolicy(permissions, {
      roles: [
        role("member", [
          allow(permissions.post.read, {
            where: sqlFunction("job_permitted", {
              args: [{ field: "id" }],
              twin: { authorId: principal.id },
            }),
          }),
        ]),
      ],
      subject: (user: { readonly id: string } | null) =>
        user === null ? null : { id: user.id, roles: ["member"] },
    });
    const permdock = getPermDockSync(fnPolicy, memberUser);
    expect(permdock.can(permissions.post.read, ownPost)).toBe(true);
    expect(permdock.can(permissions.post.read, otherPost)).toBe(false);
    const snapshot = permdock.snapshot();
    if (snapshot instanceof Promise) {
      throw new TypeError("expected JSON snapshot");
    }
    const grant = expandSnapshot(snapshot).grants.find(
      (item) => item.permission === "post.read",
    );
    expect(grant?.portable).not.toBe(false);
    expect(grant?.where).toMatchObject({
      op: "sqlFunction",
      name: "job_permitted",
    });
  });

  it("derives tenant and team instances", async () => {
    const scoped = definePermissions({
      post: resource({
        actions: ["read"],
        collection: ["list"],
        relations: { org: { field: "orgId", memberOf: "tenant" } },
      }),
    });
    const scopedPolicy = definePolicy(scoped, {
      roles: [role("viewer", [allow(scoped.post.read)], { on: "tenant" })],
      scopes: { tenant: { key: "orgId" } },
      subject: () => ({
        id: "u1",
        memberships: [{ scope: "tenant", id: "o1", roles: ["viewer"] }],
      }),
    });
    const permdock = getPermDockSync(
      scopedPolicy,
      { id: "u1" },
      { tenant: "o1" },
    );
    expect(permdock.tenants()).toStrictEqual(["o1"]);
    expect(
      permdock.tenant("o1").can(scoped.post.read, { id: "p1", orgId: "o1" }),
    ).toBe(true);
    expect(
      permdock.tenant("o2").can(scoped.post.read, { id: "p1", orgId: "o1" }),
    ).toBe(false);
  });
});

describe("decide alternatives", () => {
  it("evaluates alternatives at the decision clock", async () => {
    const tenancy = definePermissions({
      doc: resource({
        id: "id",
        actions: ["read"],
        collection: ["list", "create"],
        relations: { org: { field: "org_id", memberOf: "organization" } },
      }),
    });
    const tenancyPolicy = definePolicy(tenancy, {
      scopes: { organization: { key: "org_id" } },
      roles: [
        role("member", [allow(tenancy.doc.read), allow(tenancy.doc.list)], {
          on: "organization",
        }),
      ],
      subject: (user: { id: string; tenant: string } | null) =>
        user === null
          ? null
          : {
              id: user.id,
              roles: [],
              tenant: user.tenant,
              memberships: [
                { scope: "organization", id: user.tenant, roles: [] },
                {
                  scope: "organization",
                  id: user.tenant,
                  roles: ["member"],
                  expiresAt: 1000,
                },
              ],
            },
    });
    const permdock = getPermDockSync(tenancyPolicy, { id: "u1", tenant: "T" });
    const decision = permdock.decide(tenancy.doc.create, undefined, {
      now: at(500),
    });
    expect(decision.outcome).toBe("denied");
    if (decision.outcome !== "denied") return;
    expect(decision.alternatives.map((leaf) => leaf.key)).toStrictEqual([
      "doc.read",
      "doc.list",
    ]);
  });
});
