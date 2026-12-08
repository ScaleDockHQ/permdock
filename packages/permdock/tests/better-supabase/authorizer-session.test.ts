import type {
  AuthorizationRequest,
  AuthorizerRuntime,
} from "better-supabase/contract";

import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { Permission } from "../../src/core/permission-types.ts";
import type { VersionCache } from "../../src/core/version-cache.ts";

import { authorizer } from "../../src/better-supabase/index.ts";
import { memoryApprovalPolicySource } from "../../src/core/approval-policies.ts";
import { canonicalJson } from "../../src/core/canonical-json.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  defineRoles,
  resource,
  role,
} from "../../src/index.ts";

type Runtime = AuthorizerRuntime<VersionCache>;

const ORG = "11111111-1111-4111-8111-111111111111";
const OTHER = "33333333-3333-4333-8333-333333333333";
const USER = "22222222-2222-4222-8222-222222222222";
const SESSION = "s:5c0b2d1e";
const IAT = 1_796_720_000;

const Quote = z.object({ id: z.string(), organization_id: z.string() });

const permissions = definePermissions({
  quote: resource(Quote, {
    id: "id",
    actions: ["read", "update"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
});
const { quote } = permissions;

const roles = defineRoles({ editor: { on: "organization" } });
const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { organization: { key: "organization_id" } },
    // SAFETY: the authorizer always passes a Subject, which this resolver returns unchanged.
    subject: (user: unknown) => user as never,
    roles: [
      role(roles.editor, [allow([quote.read, quote.update])], {
        on: "organization",
      }),
    ],
  },
);

/** A new claims object on every call, as a verifier builds per check. */
const claims = (tenant: string = ORG) => ({
  sub: USER,
  iat: IAT,
  role: "authenticated",
  tenant_id: tenant,
  memberships: [ORG, OTHER].map((id) => ({
    scope: "organization",
    id,
    roles: ["editor"],
  })),
});

const row = (tenant: string = ORG) => ({ id: "q1", organization_id: tenant });

const request = (
  action: Permission,
  tenant: string = ORG,
  context: AuthorizationRequest<Permission>["context"] = {},
): AuthorizationRequest<Permission> => ({
  subject: { type: "user", id: USER, properties: { claims: claims(tenant) } },
  action,
  resource: { type: "quotes", properties: row(tenant) },
  context: { tenant, ...context },
});

/** A request-scope memo that counts the instances it built. */
const counting = () => {
  const answers = new Map<string, Promise<unknown>>();
  return {
    keys: (): readonly string[] => [...answers.keys()],
    memo: {
      once<T>(key: string, load: () => Promise<T>): Promise<T> {
        if (!answers.has(key)) answers.set(key, load());
        // SAFETY: every key is written once above with the promise of a load of the same T.
        return answers.get(key) as Promise<T>;
      },
    },
  };
};

const pd = authorizer({ policy });

describe("authorizer with better-supabase's runtime.sessionKey", () => {
  it("builds one instance for one session, tenant and intent whatever claims object arrives", async () => {
    const scope = counting();
    const runtime: Runtime = { memo: scope.memo, sessionKey: SESSION };
    const outcomes = [
      await pd.evaluate(request(quote.read), runtime),
      await pd.evaluate(request(quote.read), runtime),
      ...((await pd.evaluations?.(
        [request(quote.read), request(quote.read)],
        runtime,
      )) ?? []),
    ];
    expect(outcomes.map((outcome) => outcome.outcome)).toStrictEqual([
      "granted",
      "granted",
      "granted",
      "granted",
    ]);
    expect(scope.keys()).toStrictEqual([
      `permdock:authorizer:[session:${canonicalJson([SESSION, USER, null, IAT])},${JSON.stringify(ORG)},"read"]`,
    ]);
  });

  it("builds another instance for another tenant or intent of the same session", async () => {
    const scope = counting();
    const runtime: Runtime = { memo: scope.memo, sessionKey: SESSION };
    await pd.evaluate(request(quote.read), runtime);
    await pd.evaluate(request(quote.read, OTHER), runtime);
    await pd.evaluate(request(quote.update), runtime);
    expect(scope.keys()).toHaveLength(3);
    expect(new Set(scope.keys()).size).toBe(3);
  });

  it("never shares an instance between two memos", async () => {
    const first = counting();
    const second = counting();
    await pd.evaluate(request(quote.read), {
      memo: first.memo,
      sessionKey: SESSION,
    });
    await pd.evaluate(request(quote.read), {
      memo: second.memo,
      sessionKey: SESSION,
    });
    expect(first.keys()).toHaveLength(1);
    expect(second.keys()).toHaveLength(1);
  });

  it("decides each session on its own claims in one memo", async () => {
    const scope = counting();
    const stranger = { ...claims(), memberships: [] };
    const held = await pd.evaluate(request(quote.read), {
      memo: scope.memo,
      sessionKey: SESSION,
    });
    const other = await pd.evaluate(
      {
        ...request(quote.read),
        subject: { type: "user", id: USER, properties: { claims: stranger } },
      },
      { memo: scope.memo, sessionKey: "s:another" },
    );
    expect(held.outcome).toBe("granted");
    expect(other.outcome).toBe("denied");
    expect(scope.keys()).toHaveLength(2);
  });

  it("keeps the claims' act in the key, so an agent run never reads the user's instance", async () => {
    const scope = counting();
    const runtime: Runtime = { memo: scope.memo, sessionKey: SESSION };
    const acting = { ...claims(), act: { kind: "agent", sub: "agent-1" } };
    await pd.evaluate(request(quote.read), runtime);
    await pd.evaluate(
      {
        ...request(quote.read),
        subject: { type: "agent", id: USER, properties: { claims: acting } },
      },
      runtime,
    );
    expect(scope.keys()).toStrictEqual([
      `permdock:authorizer:[session:${canonicalJson([SESSION, USER, null, IAT])},${JSON.stringify(ORG)},"read"]`,
      `permdock:authorizer:[session:${canonicalJson([SESSION, USER, acting.act, IAT])},${JSON.stringify(ORG)},"read"]`,
    ]);
  });

  it("builds another instance for a token of the session issued at another time", async () => {
    const scope = counting();
    const runtime: Runtime = { memo: scope.memo, sessionKey: SESSION };
    const reissued = { ...claims(), iat: IAT + 60, memberships: [] };
    const held = await pd.evaluate(request(quote.read), runtime);
    const later = await pd.evaluate(
      {
        ...request(quote.read),
        subject: { type: "user", id: USER, properties: { claims: reissued } },
      },
      runtime,
    );
    expect(held.outcome).toBe("granted");
    expect(later.outcome).toBe("denied");
    expect(scope.keys()).toHaveLength(2);
  });

  it("denies a request without claims and never reads the session's instance", async () => {
    const scope = counting();
    const runtime: Runtime = { memo: scope.memo, sessionKey: SESSION };
    await pd.evaluate(request(quote.read), runtime);
    const anonymous = await pd.evaluate(
      { ...request(quote.read), subject: { type: "anonymous", id: "" } },
      runtime,
    );
    expect(anonymous.outcome).toBe("denied");
    expect(scope.keys()).toHaveLength(2);
  });

  it.each([undefined, "", 7])(
    "keys on the claims when sessionKey is %o",
    async (sessionKey) => {
      const scope = counting();
      // SAFETY: a release below 0.100 sends no sessionKey, and a malformed one must not key; both are outside the 0.100 type.
      const runtime = { memo: scope.memo, sessionKey } as Runtime;
      await pd.evaluate(request(quote.read), runtime);
      await pd.evaluate(request(quote.read, OTHER), runtime);
      expect(scope.keys()).toStrictEqual([
        `permdock:authorizer:${canonicalJson([claims(), ORG, "read"])}`,
        `permdock:authorizer:${canonicalJson([claims(OTHER), OTHER, "read"])}`,
      ]);
    },
  );
});

describe("authorizer with a permission key", () => {
  // SAFETY: better-supabase sends a tool's permission as the key from the provider's operation table; the authorizer's type names the leaf.
  const keyed = (key: string): Permission => key as never;

  it("answers key() with the key of one of the policy's permissions", () => {
    expect(pd.key(keyed("quote.read"))).toBe("quote.read");
    expect(pd.key(quote.read)).toBe("quote.read");
  });

  it.each(["nothing.here", "", "__proto__", "quote"])(
    "throws in key() for %o",
    (key) => {
      expect(() => pd.key(keyed(key))).toThrow(TypeError);
    },
  );

  it("decides a key as it decides the leaf, in evaluate and evaluations", async () => {
    const scope = counting();
    const runtime: Runtime = { memo: scope.memo, sessionKey: SESSION };
    const asked = request(keyed("quote.read"));
    expect(await pd.evaluate(asked, runtime)).toStrictEqual(
      await pd.evaluate(request(quote.read), runtime),
    );
    expect(await pd.evaluations?.([asked], runtime)).toStrictEqual([
      { outcome: "granted" },
    ]);
    expect(scope.keys()).toHaveLength(1);
  });

  it("denies a key the policy does not define", async () => {
    const asked = request(keyed("nothing.here"));
    expect(await pd.evaluate(asked)).toMatchObject({ outcome: "denied" });
    expect(await pd.evaluations?.([asked])).toMatchObject([
      { outcome: "denied" },
    ]);
  });
});

describe("authorizer with context.untrusted", () => {
  const guarded = authorizer({
    policy,
    options: {
      approvalPolicies: memoryApprovalPolicySource([
        { permission: "quote.update", untrusted: true, approval: "human" },
      ]),
    },
  });

  it("asks for approval after untrusted content, in evaluate and evaluations", async () => {
    const asked = request(quote.update, ORG, { untrusted: true });
    expect(await guarded.evaluate(asked)).toMatchObject({
      outcome: "approval-required",
    });
    expect(await guarded.evaluations?.([asked])).toMatchObject([
      { outcome: "approval-required" },
    ]);
  });

  it.each([undefined, false, "true", 1])(
    "grants as before when untrusted is %o",
    async (untrusted) => {
      // SAFETY: only `true` marks a run untrusted; the other values come from a caller outside the contract.
      const context = {
        untrusted,
      } as AuthorizationRequest<Permission>["context"];
      const asked = request(quote.update, ORG, context);
      expect(await guarded.evaluate(asked)).toStrictEqual({
        outcome: "granted",
      });
      expect(await guarded.evaluations?.([asked])).toStrictEqual([
        { outcome: "granted" },
      ]);
    },
  );

  it("leaves a permission no untrusted policy names granted", async () => {
    expect(
      await guarded.evaluate(request(quote.read, ORG, { untrusted: true })),
    ).toStrictEqual({ outcome: "granted" });
  });
});
