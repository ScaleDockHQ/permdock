import { beforeAll, describe, expect, it } from "vitest";
import { z } from "zod";

import type { DecisionEvent } from "../../src/core/event-types.ts";
import type {
  OcsfAttestor,
  OcsfChainHead,
  VerifyOcsfChainResult,
} from "../../src/server/ocsf-attestation.ts";

import { toOcsf } from "../../src/core/ocsf.ts";
import {
  ocsfAttestor,
  verifyOcsfChain,
} from "../../src/server/ocsf-attestation.ts";

type Jwk = { readonly kty: string; readonly crv?: string };
type Json = Record<string, unknown>;

const AUTHORITY = "https://app.example.com";
const CHAIN = "audit-1";

const keyPair = async (): Promise<{ key: Jwk; publicKey: Jwk }> => {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  // SAFETY: an exported P-256 key is a JWK with kty and crv.
  return {
    key: (await crypto.subtle.exportKey("jwk", pair.privateKey)) as Jwk,
    publicKey: (await crypto.subtle.exportKey("jwk", pair.publicKey)) as Jwk,
  };
};

const decision = (id: string) => {
  const event: DecisionEvent = {
    type: "decision",
    at: "2026-12-15T10:00:00.000Z",
    outcome: "granted",
    permission: "post.delete",
    scope: "post:delete",
    resource: { type: "post", id },
    subject: {
      principal: { id: "u_1", roles: ["member"] },
      actor: { id: "agent_1", kind: "agent" },
    },
    trusted: true,
    call: "adapter",
  };
  const ocsf = toOcsf(event);
  if (ocsf === undefined) {
    throw new Error("the event has a time");
  }
  return ocsf;
};

describe("OCSF record_integrity", () => {
  let key: Jwk;
  let publicKey: Jwk;

  beforeAll(async () => {
    ({ key, publicKey } = await keyPair());
  });

  const attestor = (previous?: OcsfChainHead): OcsfAttestor =>
    ocsfAttestor({
      key,
      authority: AUTHORITY,
      chain: CHAIN,
      ...(previous === undefined ? {} : { previous }),
    });

  /** Three chained events, read back as a log store returns them. */
  const stored = async (): Promise<Json[]> => {
    const { attest } = attestor();
    const events = await Promise.all(
      ["a", "b", "c"].map((id) => attest(decision(id))),
    );
    // SAFETY: each attested event is a JSON object.
    return JSON.parse(JSON.stringify(events)) as Json[];
  };

  const verify = (
    events: readonly unknown[],
    overrides: Partial<Parameters<typeof verifyOcsfChain>[1]> = {},
  ): Promise<VerifyOcsfChainResult> =>
    verifyOcsfChain(events, {
      jwks: { keys: [publicKey] },
      authority: AUTHORITY,
      chain: CHAIN,
      ...overrides,
    });

  it("finds a changed event", async () => {
    const [first, second, third] = await stored();
    const changed = { ...second, message: "post.delete denied" };
    expect(await verify([first, changed, third])).toStrictEqual({
      ok: false,
      index: 1,
      reason: "altered",
    });
  });

  it("reports an event nested too deeply to read, wherever it is nested", async () => {
    const [event] = await stored();
    const deep: unknown = JSON.parse(
      `${"[".repeat(50_000)}${"]".repeat(50_000)}`,
    );
    const [attestation] = z
      .array(z.record(z.string(), z.unknown()))
      .parse(event?.["attestation_list"]);
    const attested = (change: Json): Json => ({
      ...event,
      attestation_list: [{ ...attestation, ...change }],
    });
    for (const changed of [
      { ...event, unmapped: deep },
      attested({ fingerprint: deep }),
    ]) {
      expect(await verify([changed])).toStrictEqual({
        ok: false,
        index: 0,
        reason: "altered",
      });
    }
    expect(await verify([attested({ prev_event: deep })])).toMatchObject({
      ok: false,
      reason: "broken-link",
    });
  });

  it("finds a removed and a reordered event", async () => {
    const [first, second, third] = await stored();
    expect(await verify([first, third])).toMatchObject({
      index: 1,
      reason: "broken-link",
    });
    expect(await verify([second, first, third])).toMatchObject({
      index: 0,
      reason: "broken-link",
    });
  });

  it("finds an event whose fingerprint was recomputed without the key", async () => {
    const [first] = await stored();
    const other = await keyPair();
    const forged = await ocsfAttestor({
      key: other.key,
      authority: AUTHORITY,
      chain: CHAIN,
    }).attest(decision("a"));
    expect(await verify([forged])).toMatchObject({ reason: "bad-signature" });
    expect(await verify([first], { jwks: { keys: [] } })).toMatchObject({
      reason: "bad-signature",
    });
  });

  it("refuses another authority, another chain and an event without an attestation", async () => {
    const [first] = await stored();
    expect(
      await verify([first], { authority: "https://other.example" }),
    ).toMatchObject({ reason: "wrong-chain" });
    expect(await verify([first], { chain: "audit-2" })).toMatchObject({
      reason: "wrong-chain",
    });
    for (const event of [decision("a"), null, "x", { attestation_list: [] }]) {
      expect(await verify([event])).toMatchObject({ reason: "not-attested" });
    }
    expect(await verify([])).toMatchObject({ ok: false, reason: "empty" });
  });

  it("refuses a second attestation and a key that is not P-256", async () => {
    const { attest } = attestor();
    const attested = await attest(decision("a"));
    await expect(attest(attested)).rejects.toThrow("already has");
    expect(() =>
      ocsfAttestor({
        key: { kty: "OKP", crv: "Ed25519" },
        authority: AUTHORITY,
        chain: CHAIN,
      }),
    ).toThrow("P-256");
    expect(() => ocsfAttestor({ key, authority: "", chain: CHAIN })).toThrow(
      "needs an authority",
    );
  });

  it("chains concurrent calls in order and verifies after a JSON round trip", async () => {
    const events = await stored();
    const result = await verify(events);
    expect(result).toMatchObject({ ok: true });
    const [first, second] = events;
    expect(first?.["attestation_list"]).not.toHaveProperty("0.prev_event");
    expect(second?.["attestation_list"]).toHaveProperty(
      "0.prev_event.type_uid",
      300301,
    );
    expect(first?.["metadata"]).toMatchObject({
      profiles: ["ai_operation", "record_integrity"],
    });
  });

  it("continues a chain from a stored head, and reports where it ends", async () => {
    const first = attestor();
    const one = await first.attest(decision("a"));
    const head = first.head();
    const second = attestor(head);
    const two = await second.attest(decision("b"));
    expect(await verify([one, two])).toStrictEqual({
      ok: true,
      head: second.head(),
    });
    expect(await verify([two])).toMatchObject({ reason: "broken-link" });
    expect(
      await verify([two], head === undefined ? {} : { previous: head }),
    ).toMatchObject({ ok: true });
    // Cutting the end leaves a valid chain with an older head.
    expect(await verify([one])).toStrictEqual({ ok: true, head });
  });

  it("keeps the chain when one event is refused", async () => {
    const chain = attestor();
    const one = await chain.attest(decision("a"));
    await expect(chain.attest(one)).rejects.toThrow("already has");
    const two = await chain.attest(decision("b"));
    expect(await verify([one, two])).toMatchObject({ ok: true });
  });
});
