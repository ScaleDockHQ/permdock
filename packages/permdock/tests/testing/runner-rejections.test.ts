import type * as Vitest from "vitest";
import type { TestContext } from "vitest";

import { describe, vi } from "vitest";
import { z } from "zod";

import type { Decision } from "../../src/core/decision.ts";
import type { PolicySource } from "../../src/core/hosted.ts";
import type {
  RevocationEvent,
  RevocationFeed,
} from "../../src/core/revocations.ts";
import type { Subject } from "../../src/core/subject.ts";

import { memoryPolicySource } from "../../src/core/hosted.ts";
import { memoryLimitStore } from "../../src/core/limits.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { testAgentSource } from "../../src/testing/conformance/agents.ts";
import {
  testCredentialVerifier,
  testRevocationFeed,
} from "../../src/testing/conformance/credentials.ts";
import { testMembershipSource } from "../../src/testing/conformance/identity.ts";
import {
  testDecisionProvider,
  testSnapshotStorage,
} from "../../src/testing/conformance/providers.ts";
import { testRelationSource } from "../../src/testing/conformance/relations.ts";
import {
  testLimitStore,
  testPolicySource,
} from "../../src/testing/conformance/runtime-stores.ts";
import { relations } from "../fixtures/graph.ts";

const rejecting = vi.hoisted(() => {
  const state: { pattern: RegExp | undefined } = { pattern: undefined };
  return state;
});

vi.mock(import("vitest"), async (importOriginal) => {
  const actual = await importOriginal<typeof Vitest>();
  const it = Object.assign(
    (
      name: string,
      fn: (context: TestContext) => unknown,
      timeout?: number,
    ): void => {
      const pattern = rejecting.pattern;
      if (pattern === undefined || !pattern.test(name)) {
        actual.it(name, fn, timeout);
        return;
      }
      actual.it(
        `rejects the broken implementation: ${name}`,
        async (context) => {
          await actual
            .expect(Promise.resolve().then(() => fn(context)))
            .rejects.toThrow();
        },
        timeout,
      );
    },
    actual.it,
  );
  return { ...actual, it };
});

function brokenFor(pattern: RegExp, register: () => void): void {
  rejecting.pattern = pattern;
  try {
    register();
  } finally {
    rejecting.pattern = undefined;
  }
}

describe("testLimitStore rejects a thenable peek", () => {
  const store = memoryLimitStore();
  brokenFor(/counts down/u, () => {
    testLimitStore({
      consume: (input) => store.consume(input),
      remaining: (input) => {
        const peeked = store.remaining(input);
        // SAFETY: deliberately thenable to prove the runner refuses an async peek.
        return Object.assign(Promise.resolve(peeked), {
          remaining: peeked?.remaining ?? 0,
        }) as never;
      },
    });
  });
});

describe("testLimitStore rejects a store that ignores by", () => {
  const store = memoryLimitStore();
  const principalOnly = (input: Parameters<typeof store.consume>[0]) => ({
    key: input.key,
    subjectId: input.subjectId,
    count: input.count,
    per: input.per,
    ...(input.now === undefined ? {} : { now: input.now }),
  });
  brokenFor(/by actor and by credential|the id by names is absent/u, () => {
    testLimitStore({
      consume: (input) => store.consume(principalOnly(input)),
      remaining: (input) => store.remaining(principalOnly(input)),
    });
  });
});

describe("testAgentSource rejects a source that answers another agent", () => {
  brokenFor(/asked id, or null|empty or unknown agent id/u, () => {
    testAgentSource(
      { agent: () => ({ id: "bot", owner: "u1", status: "active" }) },
      { agents: [{ id: "other-bot" }] },
    );
  });
});

describe("testAgentSource rejects a record its caller can change", () => {
  brokenFor(/cannot change/u, () => {
    testAgentSource(
      {
        agent: (id) =>
          id === "bot" ? { id, owner: "u1", status: "active" } : null,
      },
      { agents: [{ id: "bot" }] },
    );
  });
});

describe("testPolicySource rejects an async current()", () => {
  const source = memoryPolicySource();
  const broken: PolicySource = {
    // SAFETY: deliberately a Promise to prove the runner refuses an async current().
    current: () => Promise.resolve(source.current()) as never,
    refresh: () => source.refresh(),
  };
  brokenFor(/./u, () => {
    testPolicySource(broken);
  });
});

describe("testMembershipSource rejects a list() that answers nothing", () => {
  brokenFor(/lists every member/u, () => {
    testMembershipSource(
      {
        membershipsFor: () => [{ scope: "tenant", id: "o1", roles: ["admin"] }],
        // SAFETY: deliberately answers nothing to prove the runner refuses it.
        list: (() => undefined) as never,
      },
      { principals: [{ id: "alice" }] },
    );
  });
});

describe("testRelationSource rejects a malformed links key", () => {
  brokenFor(/follows each link/u, () => {
    testRelationSource(relations, {
      objects: [{ resource: "folder", id: "deep" }],
      expect: { links: { "folder-eng-team": "eng-team" } },
    });
  });
});

describe("testRevocationFeed rejects a feed that delivers malformed events", () => {
  const listeners = new Set<(event: RevocationEvent) => void>();
  const feed: RevocationFeed = {
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    revoke(event) {
      for (const listener of listeners) {
        try {
          listener(event);
        } catch {
          // A throwing listener must not stop delivery.
        }
      }
    },
  };
  brokenFor(/rejects an event/u, () => {
    testRevocationFeed(feed);
  });
});

describe("testCredentialVerifier rejects a live key that is not an API key", () => {
  brokenFor(/verifies the live key/u, () => {
    testCredentialVerifier(
      { verify: () => null, touch: () => undefined },
      { key: "not-an-api-key" },
    );
  });
});

describe("testDecisionProvider rejects a provider outside the contract", () => {
  const permission = definePermissions({
    post: resource(z.object({ id: z.string() }), {
      id: "id",
      actions: ["read"],
    }),
  }).post.read;
  const subject: Subject = { principal: { id: "u1" }, context: {} };
  const local = async ({ local: decision }: { readonly local: Decision }) =>
    decision;
  brokenFor(/./u, () => {
    testDecisionProvider(
      {
        name: "",
        handles: () => false,
        // SAFETY: deliberately an outcome outside the three to prove the runner refuses it.
        decide: async () => ({ outcome: "maybe" }) as never,
        permitted: async () => [""],
      },
      {
        permission,
        subject,
        unavailable: {
          name: "offline",
          handles: () => true,
          decide: async () => {
            throw new TypeError("offline");
          },
        },
      },
    );
  });
  brokenFor(/one of the three outcomes/u, () => {
    testDecisionProvider(
      {
        name: "empty-denial",
        handles: () => true,
        decide: async () => ({
          outcome: "denied",
          denials: [],
          alternatives: [],
        }),
      },
      { permission, subject },
    );
  });
  brokenFor(/transport fails/u, () => {
    testDecisionProvider(
      { name: "local", handles: () => true, decide: local },
      {
        permission,
        subject,
        unavailable: {
          name: "open",
          handles: () => true,
          // SAFETY: deliberately a grant on failure to prove the runner refuses fail-open.
          decide: async () => ({ outcome: "granted" }) as never,
        },
      },
    );
  });
});

describe("testSnapshotStorage rejects a storage that loses writes", () => {
  brokenFor(/./u, () => {
    testSnapshotStorage({
      getItem: () => "stale",
      setItem: () => undefined,
      removeItem: () => undefined,
    });
  });
});
