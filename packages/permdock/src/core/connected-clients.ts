import type { RevocationEvent, RevocationFeed } from "./revocations.ts";
import type { Delegation } from "./subject.ts";

import { compact, isRecord } from "./compact.ts";
import { freezeCopy } from "./freeze.ts";

/**
 * A client a principal authorised to act for it: an OAuth client, an MCP
 * client, an agent.
 */
export type ConnectedClient = {
  /** The client id the authorization server knows. */
  readonly id: string;
  /** The stable name `ClientNames` gives the client. */
  readonly name?: string;
  readonly title?: string;
  /** The tenant the authorisation is for; absent when it holds in every tenant. */
  readonly tenant?: string;
  /** What the principal authorised. `describeConsent` reads it. */
  readonly delegation: Delegation;
  /** RFC 3339. */
  readonly authorizedAt?: string;
  /** RFC 3339. */
  readonly lastUsedAt?: string;
  /** RFC 3339. */
  readonly expiresAt?: string;
  /**
   * The sessions (`sid`) of the tokens the client holds. `revoke` ends their
   * connections.
   */
  readonly sessions?: readonly string[];
};

export type ConnectedClientQuery = {
  readonly principal: string;
  /** Narrows to the authorisations that hold in this tenant. */
  readonly tenant?: string;
};

/**
 * The clients a principal authorised, for a "connected apps" page: list them
 * and end one. The application's authorization server owns the grants; PermDock
 * never reads this source on the decision path.
 */
export type ConnectedClientSource = {
  /** Names the implementation in errors and events. */
  readonly name?: string;
  /**
   * The clients `principal` authorised, none for an unknown principal. With
   * `tenant`: the ones for that tenant and the ones that hold in every tenant.
   */
  clientsFor: (
    query: ConnectedClientQuery,
  ) => readonly ConnectedClient[] | Promise<readonly ConnectedClient[]>;
  /**
   * Ends what `clientsFor` lists for `client` under the same query, so the
   * client's tokens stop verifying, and publishes to the `RevocationFeed`: one
   * `changed` event for the principal, and one `session-revoked` event per
   * listed session. `true` when an authorisation ended; never another
   * principal's.
   */
  revoke: (
    query: ConnectedClientQuery & { readonly client: string },
  ) => boolean | Promise<boolean>;
};

/** One authorisation as `memoryConnectedClientSource` holds it. */
export type ConnectedClientRecord = ConnectedClient & {
  readonly principal: string;
};

export type MemoryConnectedClientSource = Omit<
  ConnectedClientSource,
  "clientsFor"
> & {
  clientsFor: (query: ConnectedClientQuery) => readonly ConnectedClient[];
  /**
   * Adds an authorisation, replacing the one the principal gave the same client
   * for the same tenant.
   */
  authorize: (record: ConnectedClientRecord) => void;
};

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

function parseRecord(input: unknown): ConnectedClientRecord {
  if (
    !isRecord(input) ||
    !nonEmpty(input["principal"]) ||
    !nonEmpty(input["id"]) ||
    !isRecord(input["delegation"]) ||
    (input["tenant"] !== undefined && !nonEmpty(input["tenant"])) ||
    (input["sessions"] !== undefined &&
      !(Array.isArray(input["sessions"]) && input["sessions"].every(nonEmpty)))
  ) {
    throw new TypeError(
      "PermDock: a connected client needs a principal, an id and a delegation",
    );
  }
  // SAFETY: the fields the source reads were checked above; the rest is carried as given.
  return freezeCopy(structuredClone(input)) as ConnectedClientRecord;
}

function sameTenant(
  record: ConnectedClientRecord,
  tenant: string | undefined,
): boolean {
  return (
    tenant === undefined ||
    record.tenant === undefined ||
    record.tenant === tenant
  );
}

/**
 * In-process connected clients for tests and single-replica apps. `revoke`
 * publishes to `revocations` when one is given; a feed that fails never keeps
 * an authorisation alive.
 */
export function memoryConnectedClientSource(
  options: {
    readonly clients?: readonly ConnectedClientRecord[];
    readonly revocations?: RevocationFeed;
  } = {},
): MemoryConnectedClientSource {
  let records: readonly ConnectedClientRecord[] = [];
  const authorize = (input: ConnectedClientRecord): void => {
    const record = parseRecord(input);
    records = [
      ...records.filter(
        (held) =>
          held.principal !== record.principal ||
          held.id !== record.id ||
          held.tenant !== record.tenant,
      ),
      record,
    ];
  };
  for (const record of options.clients ?? []) {
    authorize(record);
  }
  const listed = (
    query: ConnectedClientQuery,
  ): readonly ConnectedClientRecord[] =>
    !isRecord(query) ||
    !nonEmpty(query.principal) ||
    (query.tenant !== undefined && !nonEmpty(query.tenant))
      ? []
      : records.filter(
          (record) =>
            record.principal === query.principal &&
            sameTenant(record, query.tenant),
        );
  const publish = async (event: RevocationEvent): Promise<void> => {
    try {
      await options.revocations?.revoke(event);
    } catch {
      // the authorisation is gone whether or not the feed took the event
    }
  };
  return Object.freeze({
    authorize,
    clientsFor(query: ConnectedClientQuery): readonly ConnectedClient[] {
      return Object.freeze(
        listed(query).map(({ principal: _principal, ...client }) =>
          Object.freeze(client),
        ),
      );
    },
    async revoke(
      query: ConnectedClientQuery & { readonly client: string },
    ): Promise<boolean> {
      const ended = listed(query).filter(
        (record) => record.id === query.client,
      );
      if (ended.length === 0) {
        return false;
      }
      records = records.filter((record) => !ended.includes(record));
      for (const record of ended) {
        // oxlint-disable-next-line no-await-in-loop -- events reach the feed in order
        await publish(
          compact({
            principal: record.principal,
            tenant: record.tenant,
            kind: "changed" as const,
          }),
        );
        for (const session of record.sessions ?? []) {
          // oxlint-disable-next-line no-await-in-loop -- events reach the feed in order
          await publish({
            principal: record.principal,
            session,
            kind: "session-revoked",
          });
        }
      }
      return true;
    },
  });
}
