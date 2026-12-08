import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { z } from "zod";

import type { AccessOutcome } from "../../src/core/access-outcome.ts";
import type { Subject } from "../../src/core/subject.ts";
import type { NextOutcomeHandlers } from "../../src/next/index.ts";

import { memoryApprovalStore } from "../../src/approvals/index.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  principal,
  resource,
  role,
} from "../../src/index.ts";
import { createPermDock } from "../../src/next/index.ts";
import * as quickStart from "../fixtures/quick-start.ts";
import * as saas from "../fixtures/saas.ts";

/** A handler per refusing outcome that throws `sent:<outcome>`. */
function sending(): Required<NextOutcomeHandlers> {
  const send = (outcome: Exclude<AccessOutcome, "granted">) => () => {
    throw new Error(`sent:${outcome}`);
  };
  return {
    anonymous: send("anonymous"),
    "no-tenant": send("no-tenant"),
    suspended: send("suspended"),
    "no-membership": send("no-membership"),
    denied: send("denied"),
    "approval-required": send("approval-required"),
  };
}

function saasFactory(
  user: saas.SaasUser | null,
  tenant: string | undefined,
  outcomes: NextOutcomeHandlers = sending(),
) {
  return createPermDock(saas.policy, {
    subject: () => user,
    tenant: () => tenant,
    outcomes,
  });
}

describe("requirePermission outcome handlers", () => {
  beforeAll(() => {
    // What `experimental.authInterrupts` sets at build time.
    vi.stubEnv("__NEXT_EXPERIMENTAL_AUTH_INTERRUPTS", "true");
  });

  afterAll(() => {
    vi.unstubAllEnvs();
  });

  it.each([
    ["anonymous", null, "acme", "anonymous"],
    ["a signed-in user with no tenant", saas.bob, undefined, "no-tenant"],
    ["a suspended tenant", saas.suspended, "globex", "suspended"],
    ["a disabled membership", saas.disabled, "globex", "suspended"],
    ["a tenant the user is no member of", saas.bob, "globex", "no-membership"],
  ] as const)(
    "runs the handler for %s",
    async (_name, user, tenant, outcome) => {
      const { requirePermission } = saasFactory(user, tenant);
      await expect(
        requirePermission(saas.permissions.project.list),
      ).rejects.toThrow(`sent:${outcome}`);
    },
  );

  it("runs the denied handler for a denial with no better outcome", async () => {
    const { requirePermission } = saasFactory(saas.bob, "acme");
    await expect(
      requirePermission(saas.permissions.billing.read),
    ).rejects.toThrow("sent:denied");
  });

  it("runs the approval-required handler before the approval error", async () => {
    const { requirePermission } = createPermDock(quickStart.policy, {
      subject: () => quickStart.memberUser,
      store: memoryApprovalStore(),
      outcomes: sending(),
    });
    await expect(
      requirePermission(quickStart.permissions.post.delete, quickStart.ownPost),
    ).rejects.toThrow("sent:approval-required");
  });

  it("resolves a granted check without running a handler", async () => {
    const { requirePermission } = saasFactory(saas.bob, "acme");
    await expect(
      requirePermission(saas.permissions.project.list),
    ).resolves.toMatchObject({ outcome: "granted" });
  });

  it("keeps the default interrupt for an outcome with no handler, and when a handler returns", async () => {
    const seen: string[] = [];
    const { requirePermission } = saasFactory(saas.suspended, "globex", {
      anonymous: () => {
        throw new Error("never");
      },
      suspended: (decision) => {
        seen.push(decision.outcome);
      },
    });
    await expect(
      requirePermission(saas.permissions.project.list),
    ).rejects.toMatchObject({ digest: "NEXT_HTTP_ERROR_FALLBACK;403" });
    expect(seen).toStrictEqual(["denied"]);
    await expect(
      saasFactory(saas.bob, "globex", {
        suspended: () => {
          throw new Error("never");
        },
      }).requirePermission(saas.permissions.project.list),
    ).rejects.toMatchObject({ digest: "NEXT_HTTP_ERROR_FALLBACK;403" });
  });

  it("merges the call's handlers over the factory's, one outcome at a time", async () => {
    const { requirePermission } = saasFactory(saas.suspended, "globex");
    await expect(
      requirePermission(saas.permissions.project.list, undefined, {
        outcomes: {
          suspended: () => {
            throw new Error("call");
          },
        },
      }),
    ).rejects.toThrow("call");
    await expect(
      requirePermission(saas.permissions.project.list, undefined, {
        tenant: "initech",
        outcomes: {
          suspended: () => {
            throw new Error("call");
          },
        },
      }),
    ).rejects.toThrow("sent:no-membership");
  });

  it("runs onDenied first, and skips the handler when onDenied throws", async () => {
    const order: string[] = [];
    const { requirePermission } = createPermDock(saas.policy, {
      subject: () => saas.suspended,
      tenant: () => "globex",
      onDenied: () => {
        order.push("onDenied");
      },
      outcomes: {
        suspended: () => {
          order.push("suspended");
          throw new Error("handled");
        },
      },
    });
    await expect(
      requirePermission(saas.permissions.project.list),
    ).rejects.toThrow("handled");
    expect(order).toStrictEqual(["onDenied", "suspended"]);
    const replaced = new Error("replaced");
    await expect(
      requirePermission(saas.permissions.project.list, undefined, {
        onDenied: () => {
          throw replaced;
        },
      }),
    ).rejects.toBe(replaced);
    expect(order).toStrictEqual(["onDenied", "suspended"]);
  });

  it("runs before interrupts not-found", async () => {
    const { requirePermission } = createPermDock(saas.policy, {
      subject: () => null,
      interrupts: "not-found",
      outcomes: sending(),
    });
    await expect(
      requirePermission(saas.permissions.project.list),
    ).rejects.toThrow("sent:anonymous");
  });

  it("leaves a boundary validation failure to assert", async () => {
    const { requirePermission } = createPermDock(quickStart.policy, {
      subject: () => quickStart.memberUser,
      outcomes: sending(),
    });
    const failure = await requirePermission(
      quickStart.permissions.post.update,
      // SAFETY: a row the schema refuses, to reach the validation denial.
      { id: 1 } as never,
    ).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(Error);
    expect(String(failure)).not.toContain("sent:");
  });

  it("denies when a handler is not a function", async () => {
    const { requirePermission } = saasFactory(saas.suspended, "globex", {
      // SAFETY: a handler from untyped configuration.
      suspended: "/suspended" as never,
    });
    await expect(
      requirePermission(saas.permissions.project.list),
    ).rejects.toMatchObject({ digest: "NEXT_HTTP_ERROR_FALLBACK;403" });
  });
});

describe("protectAction refusals", () => {
  const Rename = z.object({ id: z.string(), title: z.string().min(2) });
  const posts = new Map(
    [quickStart.ownPost, quickStart.otherPost].map((post) => [post.id, post]),
  );

  function rename(subject: () => quickStart.User | Subject | null) {
    const { protectAction } = createPermDock(quickStart.policy, {
      // SAFETY: createPermDock accepts a resolved Subject wherever it takes the policy's user.
      subject: subject as () => quickStart.User | null,
      store: memoryApprovalStore(),
    });
    return protectAction(quickStart.permissions.post.update, {
      input: Rename,
      data: (input) => posts.get(input.id),
    })(() => "renamed");
  }

  function agent(readOnly: boolean): Subject {
    return {
      principal: { id: "u1", orgId: "o1", roles: ["member"] },
      context: {},
      actor: { id: "agent-7", kind: "agent", readOnly },
      delegation: { scopes: ["post:read", "post:update"] },
    };
  }

  it("carries no outcome on a granted result", async () => {
    await expect(
      rename(() => quickStart.memberUser)({ id: "p1", title: "Launch" }),
    ).resolves.toStrictEqual({ ok: true, value: "renamed" });
  });

  it("carries the outcome of a denial", async () => {
    const denied = await rename(() => quickStart.memberUser)({
      id: "p2",
      title: "Launch",
    });
    expect(denied).toMatchObject({
      ok: false,
      outcome: "denied",
      problem: { status: 403 },
    });
    expect(denied).not.toHaveProperty("code");
    await expect(
      rename(() => null)({ id: "p1", title: "Launch" }),
    ).resolves.toMatchObject({
      ok: false,
      outcome: "anonymous",
      problem: { status: 401 },
    });
  });

  it("carries the outcome of a suspended tenant", async () => {
    const { protectAction } = createPermDock(saas.policy, {
      subject: () => saas.suspended,
      tenant: () => "globex",
    });
    const create = protectAction(saas.permissions.project.create, {
      input: z.object({}),
    })(() => "created");
    await expect(create({})).resolves.toMatchObject({
      ok: false,
      outcome: "suspended",
      problem: { status: 403 },
    });
  });

  it("carries approval-required", async () => {
    const { protectAction } = createPermDock(quickStart.policy, {
      subject: () => quickStart.memberUser,
      store: memoryApprovalStore(),
    });
    const remove = protectAction(quickStart.permissions.post.delete, {
      input: z.object({ id: z.string() }),
      data: (input) => posts.get(input.id),
    })(() => "removed");
    await expect(remove({ id: "p1" })).resolves.toMatchObject({
      ok: false,
      outcome: "approval-required",
    });
  });

  it("carries the code read-only-actor for a write a read-only actor asks for", async () => {
    const result = await rename(() => agent(true))({
      id: "p1",
      title: "Launch",
    });
    expect(result).toMatchObject({
      ok: false,
      outcome: "denied",
      code: "read-only-actor",
      problem: { status: 403 },
    });
    expect(JSON.parse(JSON.stringify(result))).toStrictEqual(result);
  });

  it("carries no code for a writable actor, granted or denied", async () => {
    await expect(
      rename(() => agent(false))({ id: "p1", title: "Launch" }),
    ).resolves.toStrictEqual({ ok: true, value: "renamed" });
    const denied = await rename(() => agent(false))({
      id: "p2",
      title: "Launch",
    });
    expect(denied).toMatchObject({ ok: false, outcome: "denied" });
    expect(denied).not.toHaveProperty("code");
  });

  it("carries no outcome for a row the resource hides", async () => {
    const hidden = definePermissions({
      report: resource(z.object({ id: z.string(), ownerId: z.string() }), {
        actions: ["read", "update"],
        disclosure: "hide",
      }),
    });
    const { protectAction } = createPermDock(
      definePolicy(hidden, {
        roles: [
          role("member", [
            allow(hidden.report.update, { where: { ownerId: principal.id } }),
          ]),
        ],
        subject: (user: { readonly id: string; readonly roles: string[] }) =>
          user,
      }),
      { subject: () => ({ id: "u1", roles: ["member"] }) },
    );
    const update = protectAction(hidden.report.update, {
      input: z.object({ id: z.string() }),
      data: (input) => ({ id: input.id, ownerId: "u9" }),
    })(() => "updated");
    const result = await update({ id: "r1" });
    expect(result).toMatchObject({ ok: false, problem: { status: 404 } });
    expect(result).not.toHaveProperty("outcome");
    expect(result).not.toHaveProperty("code");
  });

  it("carries no outcome where no decision refused", async () => {
    const invalid = await rename(() => quickStart.memberUser)({
      id: "p1",
      title: "x",
    });
    expect(invalid).toMatchObject({ ok: false, problem: { status: 400 } });
    expect(invalid).not.toHaveProperty("outcome");
    const missing = await rename(() => quickStart.memberUser)({
      id: "nope",
      title: "Launch",
    });
    expect(missing).toMatchObject({ ok: false, problem: { status: 404 } });
    expect(missing).not.toHaveProperty("outcome");
  });
});
