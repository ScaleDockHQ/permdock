import { redirect } from "next/navigation";
import { renderToString } from "react-dom/server";
import { prerender } from "react-dom/static";
import { Temporal } from "temporal-polyfill";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import type { Decision } from "../../src/core/decision.ts";

import {
  memoryApprovalStore,
  resolveApproval,
} from "../../src/approvals/index.ts";
import { APPROVAL_HEADER } from "../../src/approvals/types.ts";
import { PermDockApprovalRequiredError } from "../../src/core/errors.ts";
import { emptySnapshot } from "../../src/core/from-snapshot.ts";
import { cacheLifeFor, createPermDock } from "../../src/next/index.ts";
import { Protected } from "../../src/react/protected.tsx";
import {
  adminUser,
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

function subjectState(user: typeof memberUser | null = memberUser) {
  let current: typeof memberUser | null = user;
  return {
    read: (): typeof memberUser | null => current,
    set: (next: typeof memberUser | null): void => {
      current = next;
    },
  };
}

async function json(response: Response): Promise<unknown> {
  return response.json();
}

/** A member factory whose `onDenied` appends `entry(decision)` to `seen`. */
function recordingMember(entry: (decision: Decision) => string) {
  const seen: string[] = [];
  const factory = createPermDock(policy, {
    subject: () => memberUser,
    onDenied: (decision) => {
      seen.push(entry(decision));
    },
  });
  return { ...factory, seen };
}

/** A POST to the decision endpoint; a string body is sent as is. */
function evaluationRequest(
  body: unknown,
  headers: Readonly<Record<string, string>> = {},
): Request {
  return new Request("https://app.example/api/permdock", {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

describe("permdock/next", () => {
  beforeAll(() => {
    // What `experimental.authInterrupts` sets at build time.
    vi.stubEnv("__NEXT_EXPERIMENTAL_AUTH_INTERRUPTS", "true");
  });

  afterAll(() => {
    vi.unstubAllEnvs();
  });

  it("exposes the documented factory surface without a module singleton", async () => {
    const first = createPermDock(policy, { subject: () => memberUser });
    const second = createPermDock(policy, { subject: () => adminUser });

    expect(Object.keys(first).toSorted()).toStrictEqual(
      [
        "PermDockProvider",
        "getPermDock",
        "getPermission",
        "getPermissions",
        "getSnapshot",
        "permdockHandler",
        "protectAction",
        "requirePermission",
      ].toSorted(),
    );

    const member = await first.getPermDock();
    const admin = await second.getPermDock();
    expect(member.can(permissions.post.publish, ownPost)).toBe(false);
    expect(admin.can(permissions.post.publish, ownPost)).toBe(true);
  });

  it("builds equivalent request-scoped instances from one factory", async () => {
    const { getPermDock } = createPermDock(policy, {
      subject: () => memberUser,
    });

    const [a, b] = await Promise.all([getPermDock(), getPermDock()]);
    expect(a.can(permissions.post.update, ownPost)).toBe(true);
    expect(b.can(permissions.post.update, ownPost)).toBe(true);
    expect(a.can(permissions.post.publish, ownPost)).toBe(
      b.can(permissions.post.publish, ownPost),
    );
  });

  it("accepts an explicit tenant and falls back to the factory resolver", async () => {
    const { getPermDock } = createPermDock(policy, {
      // A resolved Subject: the policy's mapper would drop the memberships.
      // SAFETY: createPermDock accepts a resolved Subject wherever it takes the policy's user.
      subject: (() => ({
        principal: {
          ...memberUser,
          memberships: [{ scope: "tenant", id: "acme", roles: ["member"] }],
        },
        context: {},
      })) as unknown as () => typeof memberUser,
      tenant: async () => "acme",
    });

    const fromFallback = await getPermDock();
    const fromQuery = await getPermDock({ tenant: "globex" });
    expect(fromFallback.subject.principal?.tenant).toBe("acme");
    expect(fromQuery.subject.principal?.tenant).toBeUndefined();
  });

  it("returns getPermission in the usePermission shape and never throws", async () => {
    const { getPermission } = createPermDock(policy, {
      subject: () => memberUser,
    });

    const allowed = await getPermission(permissions.post.update, ownPost);
    expect(allowed).toStrictEqual({
      allowed: true,
      status: "ready",
      decision: allowed.decision,
    });
    expect(allowed.decision.outcome).toBe("granted");

    const denied = await getPermission(permissions.post.update, otherPost);
    expect(denied.allowed).toBe(false);
    expect(denied.status).toBe("ready");
    expect(denied.decision.outcome).toBe("denied");
  });

  it("returns getPermissions as frozen JSON and denies a throwing entry only", async () => {
    const { getPermissions } = createPermDock(policy, {
      subject: () => memberUser,
    });
    const states = await getPermissions({
      edit: [permissions.post.update, ownPost],
      other: [permissions.post.update, otherPost],
      broken: [
        permissions.post.update,
        {
          get id(): never {
            throw new Error("boom");
          },
        },
      ],
    });
    expect(Object.isFrozen(states)).toBe(true);
    expect(states.edit).toStrictEqual({ allowed: true, outcome: "granted" });
    expect(states.other.allowed).toBe(false);
    expect(states.other.outcome).toBe("denied");
    expect(states.broken.allowed).toBe(false);
    expect(JSON.parse(JSON.stringify(states))).toStrictEqual(states);
  });

  it("denies every getPermissions entry when the instance cannot be built", async () => {
    const { getPermissions } = createPermDock(policy, {
      subject: () => memberUser,
      wrap: () => {
        throw new Error("wrap failed");
      },
    });
    const states = await getPermissions({
      edit: [permissions.post.update, ownPost],
    });
    expect(states.edit.allowed).toBe(false);
  });

  it("runs the factory onDenied after a per-call handler is omitted", async () => {
    const { seen, getPermDock } = recordingMember(
      (decision) => decision.outcome,
    );

    const permdock = await getPermDock();
    expect(() => permdock.assert(permissions.post.publish, ownPost)).toThrow(
      /post.publish/u,
    );
    expect(seen).toStrictEqual(["denied"]);
  });

  it("resolves requirePermission to the granted decision", async () => {
    const { requirePermission } = createPermDock(policy, {
      subject: () => memberUser,
    });
    const decision = await requirePermission(permissions.post.update, ownPost);
    expect(decision.outcome).toBe("granted");
  });

  it("interrupts a denial with forbidden for a subject and unauthorized for anonymous", async () => {
    const member = recordingMember(() => "factory");
    const { seen } = member;
    const anonymous = createPermDock(policy, { subject: () => null });

    await expect(
      member.requirePermission(permissions.post.update, otherPost),
    ).rejects.toMatchObject({ digest: "NEXT_HTTP_ERROR_FALLBACK;403" });
    await expect(
      anonymous.requirePermission(permissions.post.read),
    ).rejects.toMatchObject({ digest: "NEXT_HTTP_ERROR_FALLBACK;401" });
    expect(seen).toStrictEqual(["factory"]);
  });

  it("answers a denial with notFound for interrupts not-found, signed in or not", async () => {
    const member = createPermDock(policy, {
      subject: () => memberUser,
      interrupts: "not-found",
    });
    const anonymous = createPermDock(policy, {
      subject: () => null,
      interrupts: "not-found",
    });

    await expect(
      member.requirePermission(permissions.post.update, otherPost),
    ).rejects.toMatchObject({ digest: "NEXT_HTTP_ERROR_FALLBACK;404" });
    await expect(
      anonymous.requirePermission(permissions.post.read),
    ).rejects.toMatchObject({ digest: "NEXT_HTTP_ERROR_FALLBACK;404" });
    await expect(
      member.requirePermission(permissions.post.update, ownPost),
    ).resolves.toMatchObject({ outcome: "granted" });
  });

  it("lets one requirePermission call pick its interrupts over the factory's", async () => {
    const auth = createPermDock(policy, { subject: () => memberUser });
    const hidden = createPermDock(policy, {
      subject: () => memberUser,
      interrupts: "not-found",
    });

    await expect(
      auth.requirePermission(permissions.post.update, otherPost, {
        interrupts: "not-found",
      }),
    ).rejects.toMatchObject({ digest: "NEXT_HTTP_ERROR_FALLBACK;404" });
    await expect(
      hidden.requirePermission(permissions.post.update, otherPost, {
        interrupts: "auth",
      }),
    ).rejects.toMatchObject({ digest: "NEXT_HTTP_ERROR_FALLBACK;403" });
  });

  it("interrupts with notFound where authInterrupts is off and forbidden only throws an Error", async () => {
    vi.stubEnv("__NEXT_EXPERIMENTAL_AUTH_INTERRUPTS", "");
    try {
      const auth = createPermDock(policy, { subject: () => memberUser });
      const hidden = createPermDock(policy, {
        subject: () => memberUser,
        interrupts: "not-found",
      });
      const plain = await auth
        .requirePermission(permissions.post.update, otherPost)
        .catch((error: unknown) => error);
      expect(plain).toBeInstanceOf(Error);
      expect(plain).not.toHaveProperty("digest");
      await expect(
        hidden.requirePermission(permissions.post.update, otherPost),
      ).rejects.toMatchObject({ digest: "NEXT_HTTP_ERROR_FALLBACK;404" });
    } finally {
      vi.stubEnv("__NEXT_EXPERIMENTAL_AUTH_INTERRUPTS", "true");
    }
  });

  it("runs the call's onDenied before the factory's, and lets it replace the interrupt", async () => {
    const member = recordingMember(() => "factory");
    const { seen } = member;
    const replaced = new Error("redirect");
    await expect(
      member.requirePermission(permissions.post.update, otherPost, {
        onDenied: () => {
          seen.push("call");
          throw replaced;
        },
      }),
    ).rejects.toBe(replaced);
    expect(seen).toStrictEqual(["call"]);
  });

  it("throws the approval error from requirePermission instead of forbidden", async () => {
    const { requirePermission } = createPermDock(policy, {
      subject: () => memberUser,
      store: memoryApprovalStore(),
    });
    await expect(
      requirePermission(permissions.post.delete, ownPost),
    ).rejects.toBeInstanceOf(PermDockApprovalRequiredError);
  });

  it("rethrows a Next.js interrupt from the subject resolver instead of going anonymous", async () => {
    const { getPermDock } = createPermDock(policy, {
      subject: () => redirect("/login"),
    });
    await expect(getPermDock()).rejects.toMatchObject({
      digest: expect.stringContaining("NEXT_REDIRECT"),
    });

    const failing = createPermDock(policy, {
      subject: () => {
        throw new Error("no session");
      },
    });
    expect((await failing.getPermDock()).subject.principal).toBeNull();
  });

  it("still writes decisions to the sink outside a request scope", async () => {
    const written: unknown[] = [];
    let flushed = 0;
    const { getPermDock } = createPermDock(policy, {
      subject: () => memberUser,
      sink: {
        write: async (events) => {
          written.push(...events);
        },
        flush: async () => {
          flushed += 1;
        },
      },
    });
    const permdock = await getPermDock();
    permdock.decide(permissions.post.update, ownPost);
    await Promise.resolve();
    expect(written).toHaveLength(1);
    expect(flushed).toBe(0);
  });

  it("answers AuthZEN evaluations from the session subject, not the body", async () => {
    const users = subjectState(memberUser);
    const { permdockHandler } = createPermDock(policy, {
      subject: () => users.read(),
    });
    const { POST } = permdockHandler();

    const forged = await POST(
      evaluationRequest({
        subject: { type: "user", id: "u2" },
        evaluations: [
          {
            resource: { type: "post", id: "p1", properties: ownPost },
            action: { name: "publish" },
          },
          {
            resource: { type: "post", id: "p1", properties: ownPost },
            action: { name: "post.update" },
          },
        ],
      }),
    );

    expect(forged.status).toBe(200);
    // SAFETY: AuthZEN response JSON produced by permdockHandler under test.
    const body = (await json(forged)) as {
      readonly evaluations: readonly {
        readonly decision: boolean;
        readonly context: { readonly permdock: { readonly outcome: string } };
      }[];
    };
    expect(body.evaluations).toHaveLength(2);
    expect(body.evaluations[0]?.decision).toBe(false);
    expect(body.evaluations[0]?.context.permdock.outcome).toBe("denied");
    expect(body.evaluations[1]?.decision).toBe(true);
    expect(body.evaluations[1]?.context.permdock.outcome).toBe("granted");
  });

  it("fails closed on unknown actions and malformed evaluation bodies", async () => {
    const { permdockHandler } = createPermDock(policy, {
      subject: () => memberUser,
    });
    const { POST } = permdockHandler();

    const unknown = await POST(
      evaluationRequest({
        evaluations: [
          { resource: { type: "post" }, action: { name: "explode" } },
        ],
      }),
    );
    // SAFETY: AuthZEN response JSON produced by permdockHandler under test.
    const unknownBody = (await json(unknown)) as {
      readonly evaluations: readonly {
        readonly decision: boolean;
        readonly context: { readonly permdock: { readonly outcome: string } };
      }[];
    };
    expect(unknownBody.evaluations[0]?.decision).toBe(false);
    expect(unknownBody.evaluations[0]?.context.permdock.outcome).toBe("denied");

    const bad = await POST(evaluationRequest("not-json"));
    expect(bad.status).toBe(400);
    expect(bad.headers.get("content-type")).toContain(
      "application/problem+json",
    );
  });

  it("refreshes a snapshot on GET and serves AuthZEN discovery", async () => {
    const { permdockHandler } = createPermDock(policy, {
      subject: () => memberUser,
      tenant: "o1",
    });
    const { GET } = permdockHandler();

    const snapshot = await GET(new Request("https://app.example/api/permdock"));
    expect(snapshot.status).toBe(200);
    // SAFETY: snapshot JSON produced by permdockHandler under test.
    const payload = (await json(snapshot)) as {
      readonly v: number;
      readonly grants: readonly (readonly [
        permission: string,
        cond: unknown,
      ])[];
    };
    expect(payload.v).toBe(3);
    expect(
      payload.grants.some(([permission]) => permission === "post.update"),
    ).toBe(true);

    const discovery = await GET(
      new Request("https://app.example/.well-known/authzen-configuration"),
    );
    // SAFETY: discovery JSON produced by permdockHandler under test.
    const meta = (await json(discovery)) as {
      readonly access_evaluations_endpoint: string;
    };
    expect(meta.access_evaluations_endpoint).toContain(
      "/access/v1/evaluations",
    );
  });

  it("resumes an approved PermDock-Approval header after a fresh decide", async () => {
    const store = memoryApprovalStore();
    const { getPermDock, permdockHandler } = createPermDock(policy, {
      subject: () => memberUser,
      store,
    });
    const permdock = await getPermDock();
    const required = permdock.decide(permissions.post.delete, ownPost);
    expect(required.outcome).toBe("approval-required");
    if (required.outcome !== "approval-required") {
      return;
    }

    const { POST } = permdockHandler();
    const pending = await POST(
      evaluationRequest({
        evaluations: [
          {
            resource: { type: "post", id: ownPost.id, properties: ownPost },
            action: { name: "delete" },
          },
        ],
      }),
    );
    // SAFETY: AuthZEN response JSON produced by permdockHandler under test.
    const pendingBody = (await json(pending)) as {
      readonly evaluations: readonly {
        readonly decision: boolean;
        readonly context: { readonly permdock: { readonly token?: string } };
      }[];
    };
    expect(pendingBody.evaluations[0]?.decision).toBe(false);
    const token = pendingBody.evaluations[0]?.context.permdock.token;
    expect(token).toBe(required.token);

    await resolveApproval(store, required.token, {
      status: "approved",
      by: { principal: { id: "u9", roles: ["admin"] }, context: {} },
    });

    const resumed = await POST(
      evaluationRequest(
        {
          evaluations: [
            {
              resource: { type: "post", id: ownPost.id, properties: ownPost },
              action: { name: "delete" },
            },
          ],
        },
        { [APPROVAL_HEADER]: required.token },
      ),
    );
    // SAFETY: AuthZEN response JSON produced by permdockHandler under test.
    const resumedBody = (await json(resumed)) as {
      readonly evaluations: readonly {
        readonly decision: boolean;
        readonly context: { readonly permdock: { readonly outcome: string } };
      }[];
    };
    expect(resumedBody.evaluations[0]?.decision).toBe(true);
    expect(resumedBody.evaluations[0]?.context.permdock.outcome).toBe(
      "granted",
    );
  });

  it("serialises a snapshot through the server PermDockProvider without blocking", async () => {
    const { PermDockProvider } = createPermDock(policy, {
      subject: () => memberUser,
    });
    const guard = (
      <Protected
        permission={permissions.post.update}
        data={ownPost}
        pending={<span>loading</span>}
        denied={<span>locked</span>}
      >
        <span>edit</span>
      </Protected>
    );
    const shell = renderToString(
      PermDockProvider({ children: [<nav key="nav">nav</nav>, guard] }),
    );
    expect(shell).toContain("nav");
    expect(shell).toContain("loading");
    const pendingRun = await prerender(PermDockProvider({ children: guard }));
    expect(await new Response(pendingRun.prelude).text()).toContain("loading");
    const { prelude } = await prerender(
      PermDockProvider({ suspend: true, children: guard }),
    );
    expect(await new Response(prelude).text()).toContain("edit");
  });

  it("hands a given snapshot to the client without reading the subject", async () => {
    const subject = vi.fn<() => typeof memberUser>(() => memberUser);
    const { PermDockProvider, getPermDock } = createPermDock(policy, {
      subject,
    });
    const snapshot = (await getPermDock()).snapshot();
    subject.mockClear();
    const { PermDockProvider: denied } = createPermDock(policy, {
      subject: () => null,
    });
    const guard = (
      <Protected
        permission={permissions.post.update}
        data={ownPost}
        pending={<span>loading</span>}
        denied={<span>locked</span>}
      >
        <span>edit</span>
      </Protected>
    );
    const { prelude } = await prerender(
      PermDockProvider({
        snapshot: Promise.resolve(snapshot),
        suspend: true,
        children: guard,
      }),
    );
    expect(await new Response(prelude).text()).toContain("edit");
    expect(subject).not.toHaveBeenCalled();
    const other = await prerender(
      denied({
        snapshot: Promise.resolve(snapshot),
        suspend: true,
        children: guard,
      }),
    );
    expect(await new Response(other.prelude).text()).toContain("edit");
  });

  it("fails closed when the subject cannot be resolved", async () => {
    const { PermDockProvider } = createPermDock(policy, {
      subject: () => {
        throw new Error("no session");
      },
    });
    const { prelude } = await prerender(
      PermDockProvider({
        suspend: true,
        children: (
          <Protected
            permission={permissions.post.update}
            data={ownPost}
            pending={<span>loading</span>}
            denied={<span>locked</span>}
          >
            <span>edit</span>
          </Protected>
        ),
      }),
    );
    expect(await new Response(prelude).text()).toContain("locked");
  });

  it("forwards the serialisable React provider props to the client provider", () => {
    const { PermDockProvider } = createPermDock(policy, {
      subject: () => memberUser,
    });
    const element = PermDockProvider({
      snapshot: Promise.resolve(emptySnapshot()),
      snapshotUrl: "/api/permdock/snapshot",
      approvals: "/api/permdock/approvals",
      maxAge: 60,
      approvalInterval: 5000,
      headers: { "x-app": "1" },
      children: null,
    });
    expect(element.props).toMatchObject({
      endpoint: "/api/permdock",
      snapshotUrl: "/api/permdock/snapshot",
      approvals: "/api/permdock/approvals",
      maxAge: 60,
      approvalInterval: 5000,
      headers: { "x-app": "1" },
    });
  });

  it("refuses to load in a browser", () => {
    vi.stubGlobal("document", {});
    try {
      expect(() =>
        createPermDock(policy, { subject: () => memberUser }),
      ).toThrow(/permdock\/next is server-only/u);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("drops a failing tenant resolver and rethrows a Next.js interrupt from it", async () => {
    const failing = createPermDock(policy, {
      subject: () => memberUser,
      tenant: () => {
        throw new Error("no cookie");
      },
    });
    expect((await failing.getPermDock()).subject.principal?.tenant).toBe(
      undefined,
    );
    const redirecting = createPermDock(policy, {
      subject: () => memberUser,
      tenant: () => redirect("/pick-tenant"),
    });
    await expect(redirecting.getPermDock()).rejects.toMatchObject({
      digest: expect.stringContaining("NEXT_REDIRECT"),
    });
  });

  it("rethrows a Next.js interrupt from getPermission", async () => {
    const { getPermission } = createPermDock(policy, {
      subject: () => redirect("/login"),
    });
    await expect(
      getPermission(permissions.post.read, ownPost),
    ).rejects.toMatchObject({
      digest: expect.stringContaining("NEXT_REDIRECT"),
    });
  });

  it("checks getPermission in the requested tenant", async () => {
    const tenants: string[] = [];
    const { getPermission } = createPermDock(policy, {
      subject: () => memberUser,
      tenant: () => {
        tenants.push("fallback");
        return "fallback";
      },
    });
    const state = await getPermission(permissions.post.update, ownPost, {
      tenant: "acme",
    });
    expect(state.allowed).toBe(true);
    expect(tenants).toStrictEqual([]);
  });

  it("keeps the factory onDenied on a frozen instance and its tenant views", async () => {
    const { seen, getPermDock } = recordingMember(
      (decision) => decision.outcome,
    );
    const permdock = await getPermDock();
    expect(Object.isFrozen(permdock)).toBe(true);
    const scoped = permdock.tenant("acme");
    expect(Object.isFrozen(scoped)).toBe(true);
    expect(() => scoped.assert(permissions.post.publish, ownPost)).toThrow(
      /post.publish/u,
    );
    expect(() =>
      permdock.team("t1").assert(permissions.post.publish, ownPost),
    ).toThrow(/post.publish/u);
    expect(seen).toStrictEqual(["denied", "denied"]);
  });

  it("denies from getPermission when the instance cannot be built", async () => {
    const { getPermission } = createPermDock(policy, {
      subject: () => memberUser,
      otel: () => {
        throw new Error("exporter down");
      },
    });
    expect(await getPermission(permissions.post.read, ownPost)).toStrictEqual({
      allowed: false,
      status: "ready",
      decision: {
        outcome: "denied",
        denials: [{ role: null, reason: "no-grant" }],
        alternatives: [],
      },
    });
  });

  it("applies wrap after otel", async () => {
    const order: string[] = [];
    const { getPermDock } = createPermDock(policy, {
      subject: () => memberUser,
      otel: (permdock) => {
        order.push("otel");
        return permdock;
      },
      wrap: (permdock) => {
        order.push("wrap");
        return permdock;
      },
    });
    await getPermDock();
    expect(order).toStrictEqual(["otel", "wrap"]);
  });

  it("checks requirePermission in the requested tenant", async () => {
    const tenants: (string | undefined)[] = [];
    const { requirePermission } = createPermDock(policy, {
      subject: () => memberUser,
      tenant: () => {
        tenants.push("fallback");
        return "fallback";
      },
    });
    const decision = await requirePermission(permissions.post.update, ownPost, {
      tenant: "acme",
    });
    expect(decision.outcome).toBe("granted");
    expect(tenants).toStrictEqual([]);
  });

  it("passes a Next.js interrupt from the server provider to the error path", async () => {
    const interrupted = createPermDock(policy, {
      subject: () => redirect("/login"),
    });
    const errors: unknown[] = [];
    const { prelude } = await prerender(
      interrupted.PermDockProvider({
        suspend: true,
        children: (
          <Protected
            permission={permissions.post.update}
            data={ownPost}
            pending={<span>loading</span>}
            denied={<span>locked</span>}
          >
            <span>edit</span>
          </Protected>
        ),
      }),
      { onError: (error) => void errors.push(error) },
    );
    const html = await new Response(prelude).text();
    expect(html).not.toContain("edit");
    expect(html).not.toContain("locked");
    expect(errors).toContainEqual(
      expect.objectContaining({
        digest: expect.stringContaining("NEXT_REDIRECT"),
      }),
    );
  });

  it("renders the tenant-scoped provider", async () => {
    const scoped = createPermDock(policy, { subject: () => memberUser });
    const guard = (
      <Protected
        permission={permissions.post.update}
        data={ownPost}
        pending={<span>loading</span>}
        denied={<span>locked</span>}
      >
        <span>edit</span>
      </Protected>
    );
    const tenantRun = await prerender(
      scoped.PermDockProvider({ tenant: "o1", suspend: true, children: guard }),
    );
    expect(await new Response(tenantRun.prelude).text()).toContain("edit");
  });

  it("writes to a sink without flush and with synchronous writes", async () => {
    const written: unknown[] = [];
    const { getPermDock } = createPermDock(policy, {
      subject: () => memberUser,
      sink: {
        write: (events) => {
          written.push(...events);
        },
      },
    });
    const permdock = await getPermDock();
    permdock.decide(permissions.post.update, ownPost);
    expect(written).toHaveLength(1);
  });
});

describe(cacheLifeFor, () => {
  const cap = { capToToken: true } as const;

  it("ignores expiresAt without capToToken", () => {
    expect(cacheLifeFor({ issuedAt: 1000, expiresAt: 1010 })).toStrictEqual({
      stale: 300,
    });
  });

  it("reads the clock without issuedAt or now", () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(1_000_000);
      expect(cacheLifeFor({ expiresAt: 1060 }, cap)).toStrictEqual({
        stale: 60,
      });
    } finally {
      vi.useRealTimers();
    }
  });

  it("uses max for values that never expire", () => {
    expect(cacheLifeFor(null)).toStrictEqual({ stale: 300 });
    expect(cacheLifeFor({ issuedAt: 100 }, cap)).toStrictEqual({ stale: 300 });
    expect(
      cacheLifeFor({ expiresAt: null }, { ...cap, max: 600 }),
    ).toStrictEqual({ stale: 600 });
  });

  it("never serves past expiresAt with capToToken and reads the clock from issuedAt", () => {
    expect(
      cacheLifeFor({ issuedAt: 1000, expiresAt: 1120 }, cap),
    ).toStrictEqual({ stale: 120 });
    expect(
      cacheLifeFor({ issuedAt: 1000, expiresAt: 5000 }, cap),
    ).toStrictEqual({ stale: 300 });
    expect(
      cacheLifeFor({ issuedAt: 1000, expiresAt: 1010 }, cap),
    ).toStrictEqual({ stale: 10 });
    expect(cacheLifeFor({ issuedAt: 1000, expiresAt: 900 }, cap)).toStrictEqual(
      { stale: 0 },
    );
    expect(
      cacheLifeFor(
        { expiresAt: 1100 },
        {
          ...cap,
          now: Temporal.Instant.fromEpochMilliseconds(1_000_000),
          min: 60,
        },
      ),
    ).toStrictEqual({ stale: 100 });
  });
});
