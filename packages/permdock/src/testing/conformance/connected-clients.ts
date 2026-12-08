import { expect, it } from "vitest";

import type {
  ConnectedClient,
  ConnectedClientSource,
  RevocationEvent,
  RevocationFeed,
} from "../../index.ts";

function isFrozenDeep(value: unknown): boolean {
  if (value === null || typeof value !== "object") {
    return true;
  }
  return (
    Object.isFrozen(value) &&
    Object.values(value).every((item) => isFrozenDeep(item))
  );
}

/**
 * Checks a `ConnectedClientSource`: `clientsFor` lists the principal's clients
 * and none for another principal; `revoke` ends one authorisation once, never
 * another principal's, and reaches `revocations` when the source publishes to
 * it. The runner revokes `client`, so pass an authorisation made for the test.
 */
export function testConnectedClientSource(
  source: ConnectedClientSource,
  options: {
    /** A principal that authorised `client`. */
    readonly principal: string;
    readonly client: string;
    readonly tenant?: string;
    /** The feed the source publishes to. */
    readonly revocations?: RevocationFeed;
  },
): void {
  const query =
    options.tenant === undefined
      ? { principal: options.principal }
      : { principal: options.principal, tenant: options.tenant };
  const unknown = "permdock-conformance-unknown";
  const ids = async (): Promise<readonly string[]> => {
    const clients: readonly ConnectedClient[] = await source.clientsFor(query);
    return clients.map((client) => client.id);
  };

  it("lists the clients the principal authorised, each with an id and a delegation", async () => {
    const clients: readonly ConnectedClient[] = await source.clientsFor(query);
    expect(Array.isArray(clients)).toBe(true);
    expect(clients.map((client) => client.id)).toContain(options.client);
    for (const client of clients) {
      expect(typeof client.id === "string" && client.id !== "").toBe(true);
      expect(
        client.delegation !== null && typeof client.delegation === "object",
      ).toBe(true);
      if (options.tenant !== undefined && client.tenant !== undefined) {
        expect(client.tenant).toBe(options.tenant);
      }
    }
    expect(isFrozenDeep(clients)).toBe(true);
  });

  it("lists nothing for an unknown or empty principal", async () => {
    expect(await source.clientsFor({ principal: unknown })).toStrictEqual([]);
    expect(await source.clientsFor({ principal: "" })).toStrictEqual([]);
  });

  it("revokes nothing for another principal or an unknown client", async () => {
    expect(
      await source.revoke({ principal: unknown, client: options.client }),
    ).toBe(false);
    expect(await source.revoke({ ...query, client: unknown })).toBe(false);
    expect(await source.revoke({ ...query, client: "" })).toBe(false);
    expect(await ids()).toContain(options.client);
  });

  it("revokes the authorisation once and publishes the revocation", async () => {
    const seen: RevocationEvent[] = [];
    const stop = options.revocations?.subscribe((event) => {
      seen.push(event);
    });
    try {
      expect(await source.revoke({ ...query, client: options.client })).toBe(
        true,
      );
      expect(await ids()).not.toContain(options.client);
      if (options.revocations !== undefined) {
        expect(
          seen.some(
            (event) =>
              event.principal === options.principal && event.kind === "changed",
          ),
        ).toBe(true);
        expect(
          seen.every((event) => event.principal === options.principal),
        ).toBe(true);
      }
      const published = seen.length;
      expect(await source.revoke({ ...query, client: options.client })).toBe(
        false,
      );
      expect(seen).toHaveLength(published);
    } finally {
      stop?.();
    }
  });
}
