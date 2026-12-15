import type { PermDock } from "../core/permdock.ts";
import type { Seeds } from "../core/seeds.ts";
import type { Membership, Principal, Subject } from "../core/subject.ts";
import type { Policy } from "../index.ts";

import { getPermDock } from "../index.ts";
import { memoryPostgrestSources } from "./memory-postgrest.ts";

/** Who a test context builds an instance for. */
export type TestUser =
  /** A fixture user of the seeds, by key or id. */
  | string
  | {
      readonly id: string;
      /** Global roles, as on the token. */
      readonly roles?: readonly string[];
      /** The memberships the subject holds; default none. */
      readonly memberships?: readonly Membership[];
      readonly kind?: Principal["kind"];
    };

/** What {@link testContext} builds the instances with. */
export type TestContextOptions = {
  /** Fixture users, tenants, memberships and custom roles to answer from. */
  readonly seeds?: Seeds;
  /** Token or request context values put on every subject. */
  readonly context?: Readonly<Record<string, unknown>>;
};

/** An in-memory request context for a unit test. */
export type TestContext = {
  /**
   * The instance for `user`, with `tenant` as its active tenant. A seeded user
   * holds the memberships of the seeds; a user that is not in the seeds holds
   * none unless the object form lists them.
   */
  readonly as: (
    user: TestUser,
    options?: { readonly tenant?: string },
  ) => Promise<PermDock>;
  /** The instance of a request without a subject. */
  readonly anonymous: () => Promise<PermDock>;
};

function seededUser(seeds: Seeds | undefined, key: string): Principal {
  const fixture = seeds?.fixtures.users[key];
  return { id: fixture?.id ?? key, kind: "user" };
}

function principalOf(seeds: Seeds | undefined, user: TestUser): Principal {
  if (typeof user === "string") {
    return seededUser(seeds, user);
  }
  return {
    id: user.id,
    kind: user.kind ?? "user",
    ...(user.roles === undefined ? {} : { roles: user.roles }),
    ...(user.memberships === undefined
      ? {}
      : { memberships: user.memberships }),
  };
}

/**
 * Builds PermDock instances for a unit test from `policy` and the fixture
 * `seeds`, with no database, token or request. It is the in-process stand-in
 * for the request context an app builds with its own sources: memberships and
 * custom roles come from the seeds through `memoryPostgrestSources`, so a test
 * checks the real policy instead of mocking the module that calls PermDock.
 * Every call builds a new instance and no state is shared between calls.
 */
export function testContext(
  policy: Policy,
  options: TestContextOptions = {},
): TestContext {
  const { seeds } = options;
  const sources = seeds === undefined ? {} : memoryPostgrestSources(seeds);
  const context = options.context ?? {};
  const instance = (
    principal: Principal | null,
    tenant: string | undefined,
  ): Promise<PermDock> => {
    const subject: Subject = {
      principal:
        principal === null || tenant === undefined
          ? principal
          : { ...principal, tenant },
      context,
    };
    return getPermDock(policy, subject, {
      ...sources,
      ...(tenant === undefined ? {} : { tenant }),
    });
  };
  return {
    as: (user, asked = {}) => instance(principalOf(seeds, user), asked.tenant),
    anonymous: () => instance(null, undefined),
  };
}
