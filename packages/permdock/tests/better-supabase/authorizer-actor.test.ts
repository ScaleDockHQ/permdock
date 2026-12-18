import type {
  AuthorizationRequest,
  AuthorizerRuntime,
} from "better-supabase/contract";

import {
  agentPermittedTools,
  agentRunContext,
} from "better-supabase/ai-sdk/agents";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { SinkEvent } from "../../src/core/event-types.ts";
import type { Permission } from "../../src/core/permission-types.ts";
import type { VersionCache } from "../../src/core/version-cache.ts";

import { memoryApprovalStore } from "../../src/approvals/store.ts";
import { authorizer } from "../../src/better-supabase/index.ts";
import { instanceCache } from "../../src/core/instance-cache.ts";
import {
  actor,
  allow,
  definePermissions,
  definePolicy,
  defineRoles,
  resource,
  role,
} from "../../src/index.ts";

const ORG = "11111111-1111-4111-8111-111111111111";
const USER = "22222222-2222-4222-8222-222222222222";
const AGENT = { kind: "agent", id: "quotes-agent", readOnly: false } as const;

const Quote = z.object({ id: z.string(), organization_id: z.string() });

const permissions = definePermissions({
  quote: resource(Quote, {
    id: "id",
    actions: ["read", "update", "delete", "send"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
});
const { quote } = permissions;
const roles = defineRoles({ editor: { on: "organization" } });

const policyFor = (delegated: readonly Permission[]) =>
  definePolicy(
    { permissions, roles },
    {
      scopes: { organization: { key: "organization_id" } },
      // SAFETY: the authorizer always passes a Subject, which this resolver returns unchanged.
      subject: (user: unknown) => user as never,
      roles: [
        role(
          roles.editor,
          [
            allow([quote.read, quote.update, quote.delete]),
            allow(quote.send, { approval: "human" }),
          ],
          { on: "organization" },
        ),
      ],
      ...(delegated.length === 0
        ? {}
        : {
            delegations: [
              {
                from: roles.editor,
                to: actor("agent"),
                permissions: delegated,
              },
            ],
          }),
    },
  );

const claims = (extra: Readonly<Record<string, unknown>> = {}) => ({
  sub: USER,
  role: "authenticated",
  tenant_id: ORG,
  memberships: [{ scope: "organization", id: ORG, roles: ["editor"] }],
  ...extra,
});

const request = (
  action: Permission,
  context: AuthorizationRequest<Permission>["context"] = {},
  extra: Readonly<Record<string, unknown>> = {},
): AuthorizationRequest<Permission> => ({
  subject: { type: "user", id: USER, properties: { claims: claims(extra) } },
  action,
  resource: {
    type: "quotes",
    id: "q1",
    properties: { id: "q1", organization_id: ORG },
  },
  context: { tenant: ORG, ...context },
});

const outcome = async (
  policy: ReturnType<typeof policyFor>,
  ...args: Parameters<typeof request>
): Promise<string> =>
  (await authorizer({ policy }).evaluate(request(...args))).outcome;

describe("authorizer with the actor better-supabase names in the context", () => {
  it("denies an in-app agent run without a policy delegation", async () => {
    const policy = policyFor([]);
    expect(await outcome(policy, quote.read)).toBe("granted");
    expect(await outcome(policy, quote.read, { actor: AGENT })).toBe("denied");
  });

  it("limits the agent to the permissions the policy delegates to it", async () => {
    const policy = policyFor([quote.read, quote.update]);
    const context = { actor: AGENT };
    expect(await outcome(policy, quote.read, context)).toBe("granted");
    expect(await outcome(policy, quote.update, context)).toBe("granted");
    expect(await outcome(policy, quote.delete, context)).toBe("denied");
    expect(await outcome(policy, quote.delete)).toBe("granted");
  });

  it("narrows an actor marked readOnly or omitting readOnly to read-only permissions", async () => {
    const policy = policyFor([quote.read, quote.update]);
    const marked = { actor: { ...AGENT, readOnly: true } };
    expect(await outcome(policy, quote.read, marked)).toBe("granted");
    expect(await outcome(policy, quote.update, marked)).toBe("denied");
    const omitted = { actor: { kind: "agent", id: "quotes-agent" } as const };
    expect(await outcome(policy, quote.read, omitted)).toBe("granted");
    expect(await outcome(policy, quote.update, omitted)).toBe("denied");
  });

  it("keeps the claims' own act, whatever the context says", async () => {
    const policy = policyFor([quote.read, quote.update]);
    expect(
      await outcome(
        policy,
        quote.update,
        { actor: AGENT },
        { act: { sub: "token-agent", kind: "agent" } },
      ),
    ).toBe("denied");
  });

  it("keeps the client's scopes for an agent on an OAuth client's token", async () => {
    const policy = policyFor([]);
    const client = { client_id: "mcp-client", scope: "quote:read" };
    const context = { actor: AGENT };
    expect(await outcome(policy, quote.read, context, client)).toBe("granted");
    expect(await outcome(policy, quote.update, context, client)).toBe("denied");
  });

  it("denies an actor without an id", async () => {
    const policy = policyFor([quote.read]);
    expect(
      await outcome(policy, quote.read, { actor: { kind: "agent", id: "" } }),
    ).toBe("denied");
  });

  it("gives the user and each agent their own instance in one memo", async () => {
    const answers = new Map<string, Promise<unknown>>();
    const runtime: AuthorizerRuntime<VersionCache> = {
      sessionKey: "s:1",
      memo: {
        once<T>(key: string, load: () => Promise<T>): Promise<T> {
          if (!answers.has(key)) answers.set(key, load());
          // SAFETY: every key is written once above with the promise of a load of the same T.
          return answers.get(key) as Promise<T>;
        },
      },
    };
    const pd = authorizer({ policy: policyFor([quote.read]) });
    for (const context of [
      {},
      { actor: AGENT },
      { actor: { ...AGENT, id: "other-agent" } },
      { actor: AGENT },
    ]) {
      await pd.evaluate(request(quote.read, context), runtime);
    }
    expect(answers.size).toBe(3);
  });

  it("never answers an agent from the user's entry in the shared instance cache", async () => {
    const pd = authorizer({
      policy: policyFor([]),
      instances: instanceCache(),
    });
    const versioned = { authz_ver: 3 };
    expect(
      (await pd.evaluate(request(quote.read, {}, versioned))).outcome,
    ).toBe("granted");
    expect(
      (await pd.evaluate(request(quote.read, { actor: AGENT }, versioned)))
        .outcome,
    ).toBe("denied");
  });

  it("names the agent on the decision event and binds its approval to it", async () => {
    const events: SinkEvent[] = [];
    const store = memoryApprovalStore();
    const pd = authorizer({
      policy: policyFor([quote.send]),
      store,
      options: {
        sink: {
          write: (batch) => {
            events.push(...batch.filter((event) => event.type === "decision"));
          },
        },
      },
    });
    const held = await pd.evaluate(request(quote.send, { actor: AGENT }));
    expect(held.outcome).toBe("approval-required");
    expect(events[0]).toMatchObject({
      subject: {
        principal: { id: USER },
        actor: { id: AGENT.id, kind: "agent" },
      },
    });
    const id =
      held.outcome === "approval-required" ? (held.approval?.id ?? "") : "";
    await store.resolve(id, {
      status: "approved",
      by: {
        principal: { id: "approver-1", kind: "user", tenant: ORG },
        context: {},
      },
    });
    // The user alone does not resume the request the agent filed.
    const user = await pd.evaluate(request(quote.send, { approval: id }));
    expect(user.outcome).not.toBe("granted");
    const agent = await pd.evaluate(
      request(quote.send, { actor: AGENT, approval: id }),
    );
    expect(agent.outcome).toBe("granted");
  });

  it("decides better-supabase's agentPermittedTools as the agent", async () => {
    const options = {
      context: {
        actor: { kind: "user", id: USER },
        tenant: ORG,
        claims: claims(),
      },
      run: agentRunContext(
        { id: AGENT.id, organizationId: ORG },
        { userId: USER, organizationId: ORG },
        ["read_quotes", "run_agent"],
      ),
      permissions: { read_quotes: "quote.read" },
    } as const;
    const shown = (delegated: readonly Permission[]) =>
      agentPermittedTools(
        // SAFETY: PermDock's authorizer also reads a permission key, which is what the agent tools send.
        authorizer({ policy: policyFor(delegated) }) as never,
        ["read_quotes"],
        options,
      );
    expect(await shown([])).toStrictEqual([false]);
    expect(await shown([quote.read])).toStrictEqual([true]);
  });
});
