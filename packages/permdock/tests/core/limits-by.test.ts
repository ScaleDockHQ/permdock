import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { Credential } from "../../src/core/credential.ts";
import type {
  LimitConsumeInput,
  LimitStore,
} from "../../src/core/interfaces.ts";
import type { GrantLimit } from "../../src/core/policy-types.ts";
import type { Subject } from "../../src/core/subject.ts";

import { allow } from "../../src/core/grant-builders.ts";
import { limits, memoryLimitStore } from "../../src/core/limits.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";

const Report = z.object({ id: z.string() });

const permissions = definePermissions({
  report: resource(Report, { id: "id", actions: ["export"] }),
});

const report = { id: "r1" };

type By = NonNullable<GrantLimit["by"]>;

function policyWith(limit: GrantLimit) {
  return definePolicy(permissions, {
    roles: [role("member", [allow(permissions.report.export, { limit })])],
    subject: (subject: Subject) => subject.principal,
  });
}

const policies: Readonly<
  Record<By | "default", ReturnType<typeof policyWith>>
> = {
  default: policyWith({ count: 1, per: 3600 }),
  principal: policyWith({ count: 1, per: 3600, by: "principal" }),
  actor: policyWith({ count: 1, per: 3600, by: "actor" }),
  credential: policyWith({ count: 1, per: 3600, by: "credential" }),
  bot: policyWith({ count: 1, per: 3600, by: "bot" }),
  client: policyWith({ count: 1, per: 3600, by: "client" }),
};

function credential(id: string, principal: string): Credential {
  return {
    v: 1,
    id,
    kind: "user",
    principal,
    permissions: [{ permission: permissions.report.export.key }],
    createdBy: principal,
    createdAt: "2026-01-01T00:00:00Z",
  };
}

function person(
  id: string,
  extra: { readonly actor?: string; readonly credential?: string } = {},
): Subject {
  return {
    context: {},
    principal: {
      id,
      roles: ["member"],
      ...(extra.credential === undefined
        ? {}
        : { credential: credential(extra.credential, id) }),
    },
    ...(extra.actor === undefined
      ? {}
      : {
          actor: { id: extra.actor, kind: "agent" },
          delegation: { scopes: [permissions.report.export.scope] },
        }),
  };
}

function outcome(by: By | "default", subject: Subject, store: LimitStore) {
  const decision = getPermDockSync(policies[by], subject, {
    limits: limits(store),
  }).decide(permissions.report.export, report);
  return decision.outcome === "denied"
    ? `denied:${decision.denials[0]?.reason}`
    : decision.outcome;
}

describe("limit.by", () => {
  it("counts per principal by default, whoever acts", () => {
    for (const by of ["default", "principal"] as const) {
      const store = memoryLimitStore();
      expect(outcome(by, person("u1", { actor: "bot-a" }), store)).toBe(
        "granted",
      );
      expect(outcome(by, person("u1", { actor: "bot-b" }), store)).toBe(
        "denied:limit",
      );
      expect(outcome(by, person("u1"), store)).toBe("denied:limit");
      expect(outcome(by, person("u2"), store)).toBe("granted");
    }
  });

  it("counts each actor of a principal on its own", () => {
    const store = memoryLimitStore();
    const a = person("u1", { actor: "bot-a" });
    const b = person("u1", { actor: "bot-b" });
    expect(outcome("actor", a, store)).toBe("granted");
    expect(outcome("actor", a, store)).toBe("denied:limit");
    expect(outcome("actor", b, store)).toBe("granted");
    expect(outcome("actor", b, store)).toBe("denied:limit");
  });

  it("never shares an actor's count between principals", () => {
    const store = memoryLimitStore();
    expect(outcome("actor", person("u1", { actor: "bot" }), store)).toBe(
      "granted",
    );
    expect(outcome("actor", person("u2", { actor: "bot" }), store)).toBe(
      "granted",
    );
    expect(outcome("actor", person("u2", { actor: "bot" }), store)).toBe(
      "denied:limit",
    );
  });

  it("denies limit-unavailable for by: 'actor' without an actor", () => {
    const store = memoryLimitStore();
    expect(outcome("actor", person("u1"), store)).toBe(
      "denied:limit-unavailable",
    );
    expect(
      getPermDockSync(policies.actor, person("u1"), {
        limits: limits(store),
      }).can(permissions.report.export, report),
    ).toBe(false);
    expect(store.size()).toBe(0);
  });

  it("counts each credential of a principal on its own", () => {
    const store = memoryLimitStore();
    const first = person("u1", { credential: "key_1" });
    const second = person("u1", { credential: "key_2" });
    expect(outcome("credential", first, store)).toBe("granted");
    expect(outcome("credential", first, store)).toBe("denied:limit");
    expect(outcome("credential", second, store)).toBe("granted");
    expect(outcome("credential", second, store)).toBe("denied:limit");
  });

  it("denies limit-unavailable for by: 'credential' without a credential", () => {
    const store = memoryLimitStore();
    expect(outcome("credential", person("u1"), store)).toBe(
      "denied:limit-unavailable",
    );
    expect(outcome("credential", person("u1", { actor: "bot" }), store)).toBe(
      "denied:limit-unavailable",
    );
    expect(store.size()).toBe(0);
  });

  it("keeps the principal, actor and credential counters apart", () => {
    const store = memoryLimitStore();
    const subject = person("u1", { actor: "u1", credential: "u1" });
    expect(outcome("principal", subject, store)).toBe("granted");
    expect(outcome("actor", subject, store)).toBe("granted");
    expect(outcome("credential", subject, store)).toBe("granted");
    expect(outcome("principal", subject, store)).toBe("denied:limit");
    expect(outcome("actor", subject, store)).toBe("denied:limit");
    expect(outcome("credential", subject, store)).toBe("denied:limit");
  });

  it("lets can peek the same counter decide consumes", () => {
    const store = memoryLimitStore();
    const subject = person("u1", { actor: "bot-a" });
    const permdock = getPermDockSync(policies.actor, subject, {
      limits: limits(store),
    });
    expect(permdock.can(permissions.report.export, report)).toBe(true);
    expect(permdock.decide(permissions.report.export, report).outcome).toBe(
      "granted",
    );
    expect(permdock.can(permissions.report.export, report)).toBe(false);
  });

  it("hands the store by and the id it counts on", () => {
    const seen: LimitConsumeInput[] = [];
    const inner = memoryLimitStore();
    const store: LimitStore = {
      consume: (input) => {
        seen.push(input);
        return inner.consume(input);
      },
      remaining: (input) => inner.remaining(input),
    };
    const subject = person("u1", { actor: "bot-a", credential: "key_1" });
    outcome("default", subject, store);
    outcome("actor", subject, store);
    outcome("credential", subject, store);
    expect(
      seen.map(({ by, subjectId, actorId, credentialId }) => ({
        by,
        subjectId,
        actorId,
        credentialId,
      })),
    ).toStrictEqual([
      {
        by: "principal",
        subjectId: "u1",
        actorId: undefined,
        credentialId: undefined,
      },
      {
        by: "actor",
        subjectId: "u1",
        actorId: "bot-a",
        credentialId: undefined,
      },
      {
        by: "credential",
        subjectId: "u1",
        actorId: undefined,
        credentialId: "key_1",
      },
    ]);
  });

  it("rejects an unknown by when the grant is defined", () => {
    expect(() =>
      allow(permissions.report.export, {
        // SAFETY: stands for a value outside the declared union.
        limit: { count: 1, per: 3600, by: "tenant" as "actor" },
      }),
    ).toThrow(/limit by on 'report.export'/u);
  });
});

function left(store: LimitStore, input: LimitConsumeInput): number {
  const consumed = store.consume(input);
  if (consumed instanceof Promise) {
    throw new TypeError("memoryLimitStore answers synchronously");
  }
  return consumed.remaining;
}

describe("memoryLimitStore keys", () => {
  const input = {
    key: "report.export",
    subjectId: "u_1",
    count: 1,
    per: 3600,
    now: { epochMilliseconds: 1_700_000_000_000 },
  };

  it("treats an absent by as 'principal'", () => {
    const store = memoryLimitStore();
    expect(left(store, input)).toBe(0);
    expect(left(store, { ...input, by: "principal" })).toBe(-1);
  });

  it("counts an actor per tenant and per principal", () => {
    const store = memoryLimitStore();
    const actor = { ...input, by: "actor" as const, actorId: "bot" };
    expect(left(store, { ...actor, tenant: "o1" })).toBe(0);
    expect(left(store, { ...actor, tenant: "o2" })).toBe(0);
    expect(left(store, { ...actor, subjectId: "u_2" })).toBe(0);
    expect(left(store, { ...actor, tenant: "o1" })).toBe(-1);
    expect(store.size()).toBe(3);
  });

  it("refuses a by whose id is missing or empty", () => {
    const store = memoryLimitStore();
    const refused: readonly LimitConsumeInput[] = [
      { ...input, by: "actor" },
      { ...input, by: "actor", actorId: "" },
      { ...input, by: "actor", credentialId: "key_1" },
      { ...input, by: "credential" },
      { ...input, by: "credential", credentialId: "" },
      { ...input, by: "credential", actorId: "bot" },
      // SAFETY: stands for a value outside the declared union.
      { ...input, by: "tenant" as "actor", actorId: "bot" },
    ];
    for (const one of refused) {
      expect(left(store, one)).toBe(-1);
      expect(store.remaining(one)?.remaining).toBe(-1);
    }
    expect(store.size()).toBe(0);
  });
});

function visitor(
  id: string,
  extra: {
    readonly client?: unknown;
    readonly actor?: { readonly id: string; readonly kind: string };
  } = {},
): Subject {
  return {
    context: extra.client === undefined ? {} : { client: extra.client },
    principal: { id, roles: ["member"] },
    ...(extra.actor === undefined
      ? {}
      : {
          actor: extra.actor,
          delegation: { scopes: [permissions.report.export.scope] },
        }),
  };
}

describe("limit.by 'bot' and 'client'", () => {
  it("counts each verified Web Bot Auth signer on its own", () => {
    const store = memoryLimitStore();
    const a = visitor("anon", { actor: { id: "key-a", kind: "web-bot-auth" } });
    const b = visitor("anon", { actor: { id: "key-b", kind: "web-bot-auth" } });
    expect(outcome("bot", a, store)).toBe("granted");
    expect(outcome("bot", a, store)).toBe("denied:limit");
    expect(outcome("bot", b, store)).toBe("granted");
  });

  it("denies an unsigned caller or another actor kind limit-unavailable under by: 'bot'", () => {
    const store = memoryLimitStore();
    expect(outcome("bot", visitor("anon"), store)).toBe(
      "denied:limit-unavailable",
    );
    expect(
      outcome(
        "bot",
        visitor("anon", { actor: { id: "x", kind: "agent" } }),
        store,
      ),
    ).toBe("denied:limit-unavailable");
    expect(store.size()).toBe(0);
  });

  it("counts each client key of the server's choosing on its own", () => {
    const store = memoryLimitStore();
    const a = visitor("anon", { client: "203.0.113.0/24" });
    const b = visitor("anon", { client: "198.51.100.0/24" });
    expect(outcome("client", a, store)).toBe("granted");
    expect(outcome("client", a, store)).toBe("denied:limit");
    expect(outcome("client", b, store)).toBe("granted");
    expect(outcome("client", b, store)).toBe("denied:limit");
  });

  it("denies limit-unavailable without a usable client key", () => {
    const store = memoryLimitStore();
    for (const client of [undefined, "", 42, { ip: "1" }]) {
      expect(outcome("client", visitor("anon", { client }), store)).toBe(
        "denied:limit-unavailable",
      );
    }
    expect(store.size()).toBe(0);
  });

  it("keeps bot, client and principal counters apart", () => {
    const store = memoryLimitStore();
    const subject = visitor("anon", {
      client: "k",
      actor: { id: "k", kind: "web-bot-auth" },
    });
    for (const by of ["principal", "bot", "client"] as const) {
      expect(outcome(by, subject, store)).toBe("granted");
    }
    for (const by of ["principal", "bot", "client"] as const) {
      expect(outcome(by, subject, store)).toBe("denied:limit");
    }
  });

  it("hands the store the id it counts on", () => {
    const seen: LimitConsumeInput[] = [];
    const inner = memoryLimitStore();
    const store: LimitStore = {
      consume: (input) => {
        seen.push(input);
        return inner.consume(input);
      },
      remaining: (input) => inner.remaining(input),
    };
    const subject = visitor("anon", {
      client: "203.0.113.0/24",
      actor: { id: "key-a", kind: "web-bot-auth" },
    });
    outcome("bot", subject, store);
    outcome("client", subject, store);
    expect(
      seen.map(({ by, botId, clientKey, actorId }) => ({
        by,
        botId,
        clientKey,
        actorId,
      })),
    ).toStrictEqual([
      { by: "bot", botId: "key-a", clientKey: undefined, actorId: undefined },
      {
        by: "client",
        botId: undefined,
        clientKey: "203.0.113.0/24",
        actorId: undefined,
      },
    ]);
  });

  it("refuses a bot or client partition whose id is missing", () => {
    const store = memoryLimitStore();
    const input = {
      key: "report.export",
      subjectId: "u_1",
      count: 1,
      per: 3600,
      now: { epochMilliseconds: 1_700_000_000_000 },
    };
    for (const one of [
      { ...input, by: "bot" as const },
      { ...input, by: "bot" as const, botId: "" },
      { ...input, by: "bot" as const, clientKey: "k" },
      { ...input, by: "client" as const },
      { ...input, by: "client" as const, clientKey: "" },
      { ...input, by: "client" as const, botId: "k" },
    ]) {
      expect(left(store, one)).toBe(-1);
    }
    expect(left(store, { ...input, by: "bot", botId: "k" })).toBe(0);
    expect(left(store, { ...input, by: "client", clientKey: "k" })).toBe(0);
    expect(store.size()).toBe(2);
  });
});
