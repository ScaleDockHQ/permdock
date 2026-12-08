import { describe, expect, it } from "vitest";

import type {
  ConnectedClientRecord,
  RevocationEvent,
} from "../../src/index.ts";

import {
  memoryConnectedClientSource,
  memoryRevocationFeed,
} from "../../src/index.ts";
import { testConnectedClientSource } from "../../src/testing/index.ts";

const mail: ConnectedClientRecord = {
  principal: "u_1",
  id: "client_mail",
  name: "mail",
  title: "Mail assistant",
  tenant: "o_1",
  delegation: { scopes: ["invoice:read"] },
  authorizedAt: "2026-11-01T09:00:00Z",
  sessions: ["s_1", "s_2"],
};
const cli: ConnectedClientRecord = {
  principal: "u_1",
  id: "client_cli",
  delegation: { scopes: ["invoice:read", "invoice:update"] },
};
const other: ConnectedClientRecord = {
  principal: "u_2",
  id: "client_mail",
  tenant: "o_1",
  delegation: { scopes: ["invoice:read"] },
};

function feed() {
  const revocations = memoryRevocationFeed();
  const events: RevocationEvent[] = [];
  revocations.subscribe((event) => {
    events.push(event);
  });
  return { revocations, events };
}

describe("memoryConnectedClientSource conformance", () => {
  const revocations = memoryRevocationFeed();
  testConnectedClientSource(
    memoryConnectedClientSource({ clients: [mail, cli, other], revocations }),
    { principal: "u_1", client: "client_mail", tenant: "o_1", revocations },
  );
});

describe("memoryConnectedClientSource without a feed", () => {
  testConnectedClientSource(
    memoryConnectedClientSource({ clients: [mail, cli, other] }),
    { principal: "u_1", client: "client_cli" },
  );
});

describe(memoryConnectedClientSource, () => {
  it("lists a tenant's clients with the ones that hold in every tenant", () => {
    const source = memoryConnectedClientSource({ clients: [mail, cli, other] });
    const idsFor = (tenant?: string): readonly string[] =>
      source
        .clientsFor(
          tenant === undefined
            ? { principal: "u_1" }
            : { principal: "u_1", tenant },
        )
        .map((client) => client.id);
    expect(idsFor()).toStrictEqual(["client_mail", "client_cli"]);
    expect(idsFor("o_1")).toStrictEqual(["client_mail", "client_cli"]);
    expect(idsFor("o_2")).toStrictEqual(["client_cli"]);
    expect(idsFor("")).toStrictEqual([]);
  });

  it("answers the client without the principal, as a frozen copy", () => {
    const source = memoryConnectedClientSource({ clients: [mail] });
    const [client] = source.clientsFor({ principal: "u_1" });
    const { principal: _principal, ...expected } = mail;
    expect(client).toStrictEqual(expected);
    expect(Object.isFrozen(client?.delegation.scopes)).toBe(true);
    expect(client?.delegation).not.toBe(mail.delegation);
  });

  it("publishes a changed event and one session-revoked event per session", async () => {
    const { revocations, events } = feed();
    const source = memoryConnectedClientSource({
      clients: [mail, cli, other],
      revocations,
    });
    expect(
      await source.revoke({ principal: "u_1", client: "client_mail" }),
    ).toBe(true);
    expect(events).toStrictEqual([
      { principal: "u_1", tenant: "o_1", kind: "changed" },
      { principal: "u_1", session: "s_1", kind: "session-revoked" },
      { principal: "u_1", session: "s_2", kind: "session-revoked" },
    ]);
    expect(source.clientsFor({ principal: "u_2" })).toHaveLength(1);
    expect(
      await source.revoke({ principal: "u_1", client: "client_cli" }),
    ).toBe(true);
    expect(events.at(-1)).toStrictEqual({ principal: "u_1", kind: "changed" });
  });

  it("revokes under a tenant only what it lists for that tenant", async () => {
    const { revocations, events } = feed();
    const source = memoryConnectedClientSource({
      clients: [mail, { ...mail, tenant: "o_2", sessions: ["s_3"] }],
      revocations,
    });
    expect(
      await source.revoke({
        principal: "u_1",
        client: "client_mail",
        tenant: "o_3",
      }),
    ).toBe(false);
    expect(
      await source.revoke({
        principal: "u_1",
        client: "client_mail",
        tenant: "o_2",
      }),
    ).toBe(true);
    expect(events).toStrictEqual([
      { principal: "u_1", tenant: "o_2", kind: "changed" },
      { principal: "u_1", session: "s_3", kind: "session-revoked" },
    ]);
    expect(
      source.clientsFor({ principal: "u_1" }).map((client) => client.tenant),
    ).toStrictEqual(["o_1"]);
  });

  it("revokes when the feed fails", async () => {
    const source = memoryConnectedClientSource({
      clients: [mail],
      revocations: {
        subscribe: () => () => undefined,
        revoke: () => {
          throw new Error("feed down");
        },
      },
    });
    expect(
      await source.revoke({ principal: "u_1", client: "client_mail" }),
    ).toBe(true);
    expect(source.clientsFor({ principal: "u_1" })).toStrictEqual([]);
    const rejecting = memoryConnectedClientSource({
      clients: [mail],
      revocations: {
        subscribe: () => () => undefined,
        revoke: () => Promise.reject(new Error("feed down")),
      },
    });
    expect(
      await rejecting.revoke({ principal: "u_1", client: "client_mail" }),
    ).toBe(true);
  });

  it("replaces an authorisation the principal gives the same client again", () => {
    const source = memoryConnectedClientSource({ clients: [mail] });
    source.authorize({ ...mail, delegation: { scopes: ["invoice:list"] } });
    source.authorize({ ...mail, tenant: "o_2" });
    expect(
      source
        .clientsFor({ principal: "u_1" })
        .map((client) => [client.tenant, client.delegation.scopes]),
    ).toStrictEqual([
      ["o_1", ["invoice:list"]],
      ["o_2", ["invoice:read"]],
    ]);
  });

  it("refuses a record without a principal, an id or a delegation", () => {
    for (const bad of [
      null,
      {},
      { ...mail, principal: "" },
      { ...mail, id: "" },
      { ...mail, delegation: undefined },
      { ...mail, delegation: "invoice:read" },
      { ...mail, tenant: "" },
      { ...mail, sessions: "s_1" },
      { ...mail, sessions: [7] },
    ]) {
      // SAFETY: records as an application's storage could hand them over.
      const record = bad as unknown as ConnectedClientRecord;
      expect(() => memoryConnectedClientSource({ clients: [record] })).toThrow(
        TypeError,
      );
      expect(() => {
        memoryConnectedClientSource().authorize(record);
      }).toThrow(TypeError);
    }
  });

  it("answers a malformed query with nothing", async () => {
    const source = memoryConnectedClientSource({ clients: [mail] });
    for (const bad of [null, undefined, "u_1", { principal: 7 }]) {
      // SAFETY: what a JavaScript caller can pass in place of a query.
      const query = bad as unknown as { principal: string; client: string };
      expect(source.clientsFor(query)).toStrictEqual([]);
      expect(await source.revoke(query)).toBe(false);
    }
    expect(source.clientsFor({ principal: "u_1" })).toHaveLength(1);
  });
});
