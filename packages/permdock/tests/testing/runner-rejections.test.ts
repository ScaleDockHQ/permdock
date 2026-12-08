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

describe("testMembershipSource rejects a lastUsed() that answers a principal nobody asked", () => {
  brokenFor(/answers lastUsed/u, () => {
    testMembershipSource(
      {
        membershipsFor: () => [],
        lastUsed: () => new Map([["mallory", 1_700_000_000]]),
      },
      { principals: [{ id: "alice" }], tenant: "o1" },
    );
  });
});

describe("testMembershipSource rejects a lastUsed() in milliseconds as a string", () => {
  brokenFor(/answers lastUsed/u, () => {
    testMembershipSource(
      {
        membershipsFor: () => [],
        // SAFETY: deliberately a string reading to prove the runner refuses it.
        lastUsed: (() => new Map([["alice", "2026-01-01"]])) as never,
      },
      { principals: [{ id: "alice" }], tenant: "o1" },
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
