import { SignJWT, exportJWK, generateKeyPair } from "jose";
import { Temporal } from "temporal-polyfill";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { TokenVerifier } from "../../src/core/interfaces.ts";

import { memoryApprovalStore } from "../../src/approvals/index.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { memoryRevocationFeed } from "../../src/core/revocations.ts";
import { role } from "../../src/core/role-builder.ts";
import { BACKCHANNEL_LOGOUT_EVENT } from "../../src/ssf/events.ts";
import { createPermDock, memoryReplayStore } from "../../src/ssf/index.ts";
import { requestBody } from "../fakes/fetch.ts";

const permissions = definePermissions({
  post: resource(z.object({ id: z.string() }), { id: "id", actions: ["read"] }),
});

const policy = definePolicy(permissions, {
  roles: [role("member", [allow(permissions.post.read)])],
  subject: () => ({ id: "u1", roles: ["member"] }),
});

const NOW = Math.floor(Date.now() / 1000);
const ISSUER = "https://login.example.com";
const AUDIENCE = "https://app.example.com/ssf";
const SESSION_REVOKED =
  "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
const CREDENTIAL_CHANGE =
  "https://schemas.openid.net/secevent/caep/event-type/credential-change";
const UNKNOWN_EVENT = "https://schemas.example.com/event-type/custom";
const RISC = "https://schemas.openid.net/secevent/risc/event-type/";

function setRequest(token: string): Request {
  return new Request("https://app.example.com/ssf", {
    method: "POST",
    headers: { "content-type": "application/secevent+jwt" },
    body: token,
  });
}

function logoutRequest(token: string): Request {
  return new Request("https://app.example.com/oidc/logout", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ logout_token: token }).toString(),
  });
}

function verifier(
  claimsFor: (token: string) => Record<string, unknown>,
): TokenVerifier {
  return {
    async verify(token, expectations) {
      if (token.startsWith("bad-")) {
        return {
          ok: false,
          reason: "invalid-token",
          cause: "invalid-signature",
        };
      }
      if (token.startsWith("typ-")) {
        return {
          ok: false,
          reason: "invalid-token",
          cause: "wrong-token-type",
        };
      }
      const claims = claimsFor(token);
      if (
        expectations.issuer !== undefined &&
        claims["iss"] !== expectations.issuer
      ) {
        return { ok: false, reason: "invalid-token", cause: "wrong-issuer" };
      }
      if (expectations.typ === "logout+jwt" && token.startsWith("set-")) {
        return {
          ok: false,
          reason: "invalid-token",
          cause: "wrong-token-type",
        };
      }
      if (expectations.typ === "secevent+jwt" && token.startsWith("logout-")) {
        return {
          ok: false,
          reason: "invalid-token",
          cause: "wrong-token-type",
        };
      }
      return {
        ok: true,
        claims,
        header: { alg: "Ed25519", typ: String(expectations.typ ?? "jwt") },
      };
    },
  };
}

describe(createPermDock, () => {
  it("throws TypeError without verifier, jwks, or discovery", () => {
    expect(() =>
      createPermDock(policy, {
        issuer: ISSUER,
        audience: AUDIENCE,
        subject: () => "u1",
      }),
    ).toThrow(TypeError);
  });

  it("throws TypeError without subject", () => {
    // SAFETY: deliberately omits the required subject option to exercise option validation.
    expect(() =>
      createPermDock(policy, {
        issuer: ISSUER,
        audience: AUDIENCE,
        verifier: verifier(() => ({})),
      } as never),
    ).toThrow(TypeError);
  });
});

describe("receiver.push", () => {
  it("accepts a signed SET without exp through jwks", async () => {
    const keys = await generateKeyPair("ES256");
    const publicJwk = {
      ...(await exportJWK(keys.publicKey)),
      kid: "idp",
      alg: "ES256",
    };
    const seen: string[] = [];
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      jwks: { keys: [publicJwk] },
      subject: (setSubject) => String(setSubject["sub"]),
      onEvent: {
        "session-revoked": ({ subject }) => {
          seen.push(subject.id);
        },
      },
    });
    const set = await new SignJWT({
      jti: "set-no-exp",
      sub_id: { format: "iss_sub", iss: ISSUER, sub: "user-1" },
      events: { [SESSION_REVOKED]: {} },
    })
      .setProtectedHeader({ alg: "ES256", kid: "idp", typ: "secevent+jwt" })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setIssuedAt()
      .sign(keys.privateKey);
    const response = await receiver.push(setRequest(set));
    expect(response.status).toBe(202);
    expect(seen).toStrictEqual(["user-1"]);
  });

  it("verifies a SET and dispatches session-revoked", async () => {
    const seen: string[] = [];
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        aud: AUDIENCE,
        iat: NOW,
        jti: "set-1",
        sub_id: { format: "iss_sub", iss: ISSUER, sub: "user-1" },
        events: {
          [SESSION_REVOKED]: { event_timestamp: 1_700_000_100, sid: "sess-1" },
        },
      })),
      subject: (setSubject) =>
        setSubject.format === "iss_sub" ? String(setSubject["sub"]) : null,
      onEvent: {
        "session-revoked": ({ subject }) => {
          seen.push(`${subject.id}:${subject.session ?? ""}`);
        },
      },
    });
    const response = await receiver.push(setRequest("set-ok"));
    expect(response.status).toBe(202);
    expect(seen).toStrictEqual(["user-1:sess-1"]);
  });

  it("binds a discovery-only receiver to the discovery issuer", async () => {
    const seen: string[] = [];
    const { receiver } = createPermDock(policy, {
      discovery: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: "https://other.example.com",
        aud: AUDIENCE,
        iat: NOW,
        jti: "set-foreign",
        sub_id: { format: "iss_sub", iss: ISSUER, sub: "user-1" },
        events: { [SESSION_REVOKED]: {} },
      })),
      subject: (setSubject) => String(setSubject["sub"]),
      onEvent: {
        "session-revoked": ({ subject }) => {
          seen.push(subject.id);
        },
      },
    });
    const response = await receiver.push(setRequest("set-foreign"));
    expect(response.status).toBe(400);
    expect(seen).toStrictEqual([]);
  });

  it("cancels pending approvals for the revoked session", async () => {
    const store = memoryApprovalStore();
    void store.create({
      v: 1,
      id: "apr-ssf",
      token: "pd1.ssf",
      permission: "post.delete",
      scope: "post:delete",
      resource: { type: "post", id: "1" },
      subject: {
        principal: { id: "user-1", roles: ["member"] },
        session: "sess-1",
      },
      detail: "pending",
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      status: "pending",
    });
    const cancelled: number[] = [];
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        aud: AUDIENCE,
        iat: NOW,
        jti: "set-cancel",
        sub_id: { format: "iss_sub", iss: ISSUER, sub: "user-1" },
        events: {
          [SESSION_REVOKED]: { event_timestamp: 1_700_000_100, sid: "sess-1" },
        },
      })),
      subject: (setSubject) =>
        setSubject.format === "iss_sub" ? String(setSubject["sub"]) : null,
      approvals: store,
    });
    receiver.on("event", (event) => {
      if (event.cancelled !== undefined) {
        cancelled.push(event.cancelled);
      }
    });
    expect((await receiver.push(setRequest("set-cancel"))).status).toBe(202);
    expect((await store.get("pd1.ssf"))?.status).toBe("rejected");
    expect((await store.get("pd1.ssf"))?.resolvedBy).toBe("system:ssf");
    expect(cancelled).toStrictEqual([1]);
  });

  it("acknowledges a replayed jti without dispatching", async () => {
    let calls = 0;
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "replay-1",
        sub_id: { format: "opaque", id: "user-1" },
        events: { [SESSION_REVOKED]: {} },
      })),
      subject: () => "user-1",
      onEvent: {
        "session-revoked": () => {
          calls += 1;
        },
      },
    });
    const { status } = await receiver.push(setRequest("set-a"));
    expect(status).toBe(202);
    expect((await receiver.push(setRequest("set-a"))).status).toBe(202);
    expect(calls).toBe(1);
  });

  it("acknowledges an unknown event unless onEvent * is set", async () => {
    const seen: string[] = [];
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "unk-1",
        sub_id: { format: "email", email: "a@example.com" },
        events: { [UNKNOWN_EVENT]: { reason: "custom" } },
      })),
      subject: () => "user-1",
      onEvent: {
        "session-revoked": () => {
          seen.push("revoked");
        },
      },
    });
    const { status } = await receiver.push(setRequest("set-unk"));
    expect(status).toBe(202);
    expect(seen).toStrictEqual([]);

    const starred: string[] = [];
    const { receiver: other } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "unk-2",
        sub_id: { format: "email", email: "a@example.com" },
        events: { [UNKNOWN_EVENT]: { reason: "custom" } },
      })),
      subject: () => "user-1",
      onEvent: {
        "*": ({ type }) => {
          starred.push(type);
        },
      },
    });
    expect((await other.push(setRequest("set-star"))).status).toBe(202);
    expect(starred).toStrictEqual([UNKNOWN_EVENT]);
  });

  it("routes an event named after an Object.prototype key to onEvent *", async () => {
    const starred: string[] = [];
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "proto-1",
        sub_id: { format: "email", email: "a@example.com" },
        events: { toString: {}, constructor: {} },
      })),
      subject: () => "user-1",
      onEvent: {
        "*": ({ type }) => {
          starred.push(type);
        },
      },
    });
    const { status } = await receiver.push(setRequest("set-proto"));
    expect(status).toBe(202);
    expect(starred).toStrictEqual(["toString", "constructor"]);
  });

  it("acknowledges an unknown subject without error", async () => {
    const seen: string[] = [];
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "nosub-1",
        sub_id: { format: "iss_sub", iss: ISSUER, sub: "other" },
        events: { [CREDENTIAL_CHANGE]: {} },
      })),
      subject: () => null,
      onEvent: {
        "credential-change": () => {
          seen.push("hit");
        },
      },
    });
    const { status } = await receiver.push(setRequest("set-nosub"));
    expect(status).toBe(202);
    expect(seen).toStrictEqual([]);
  });

  it("returns RFC 8935 invalid_key when verification fails", async () => {
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({})),
      subject: () => "user-1",
    });
    const response = await receiver.push(setRequest("bad-sig"));
    expect(response.status).toBe(400);
    expect(await response.json()).toStrictEqual({
      err: "invalid_key",
      description: "invalid-signature",
    });
  });

  it("returns 500 when a handler throws so the transmitter retries", async () => {
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      replay: memoryReplayStore(),
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "throw-1",
        sub: "user-1",
        events: { [SESSION_REVOKED]: {} },
      })),
      subject: () => "user-1",
      onEvent: {
        "session-revoked": () => {
          throw new Error("boom");
        },
      },
    });
    const response = await receiver.push(setRequest("set-throw"));
    expect(response.status).toBe(500);
  });
});

describe("receiver.logout", () => {
  it("dispatches session-revoked joined on sid", async () => {
    const seen: Array<{ id: string; session?: string }> = [];
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "logout-1",
        sub: "user-9",
        sid: "sess-9",
        events: { [BACKCHANNEL_LOGOUT_EVENT]: {} },
      })),
      subject: (setSubject, meta) => ({
        id: String(setSubject["sub"] ?? setSubject["id"]),
        ...(meta?.session === undefined ? {} : { session: meta.session }),
      }),
      onEvent: {
        "session-revoked": ({ subject }) => {
          seen.push({
            id: subject.id,
            ...(subject.session === undefined
              ? {}
              : { session: subject.session }),
          });
        },
      },
    });
    const response = await receiver.logout(logoutRequest("logout-ok"));
    expect(response.status).toBe(200);
    expect(seen).toStrictEqual([{ id: "user-9", session: "sess-9" }]);
  });

  it("returns 400 invalid_request when nonce is present", async () => {
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "logout-nonce",
        sub: "user-9",
        nonce: "abc",
        events: { [BACKCHANNEL_LOGOUT_EVENT]: {} },
      })),
      subject: () => "user-9",
    });
    const response = await receiver.logout(logoutRequest("logout-nonce"));
    expect(response.status).toBe(400);
    expect(await response.json()).toStrictEqual({ error: "invalid_request" });
  });

  it("returns 400 when typ is not logout+jwt", async () => {
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "set-as-logout",
        events: { [BACKCHANNEL_LOGOUT_EVENT]: {} },
      })),
      subject: () => "user-9",
    });
    const response = await receiver.logout(logoutRequest("set-not-logout"));
    expect(response.status).toBe(400);
    expect(await response.json()).toStrictEqual({ error: "invalid_request" });
  });

  it("returns 400 when verification fails", async () => {
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({})),
      subject: () => "user-9",
    });
    const response = await receiver.logout(logoutRequest("bad-logout"));
    expect(response.status).toBe(400);
    expect(await response.json()).toStrictEqual({ error: "invalid_request" });
  });
});

describe("receiver.poll", () => {
  it("fetches SETs, dispatches, and acknowledges jtis", async () => {
    const seen: string[] = [];
    const fetches: unknown[] = [];
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "poll-1",
        sub_id: { format: "opaque", id: "user-2" },
        events: { [SESSION_REVOKED]: {} },
      })),
      subject: () => "user-2",
      onEvent: {
        "session-revoked": ({ subject }) => {
          seen.push(subject.id);
        },
      },
    });
    const result = await receiver.poll({
      endpoint: "https://login.example.com/ssf/poll",
      fetch: async (_url, init) => {
        fetches.push(JSON.parse(requestBody(init)));
        if (fetches.length === 1) {
          return new Response(
            JSON.stringify({ sets: { "poll-1": "set-poll" } }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ sets: {} }), { status: 200 });
      },
    });
    expect(result).toStrictEqual({ acked: ["poll-1"] });
    expect(seen).toStrictEqual(["user-2"]);
    expect(fetches[1]).toMatchObject({ acks: ["poll-1"] });
  });

  it("retains a jti when the handler fails", async () => {
    const fetches: unknown[] = [];
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "poll-fail",
        sub_id: { format: "opaque", id: "user-2" },
        events: { [SESSION_REVOKED]: {} },
      })),
      subject: () => "user-2",
      onEvent: {
        "session-revoked": () => {
          throw new Error("nope");
        },
      },
    });
    const result = await receiver.poll({
      endpoint: "https://login.example.com/ssf/poll",
      fetch: async (_url, init) => {
        fetches.push(JSON.parse(requestBody(init)));
        return new Response(
          JSON.stringify({ sets: { "poll-fail": "set-poll" } }),
          { status: 200 },
        );
      },
    });
    expect(result).toStrictEqual({ acked: [] });
    expect(fetches).toHaveLength(1);
  });
});

describe("receiver.on", () => {
  it("emits audit events and is not a decision input", async () => {
    const events: string[] = [];
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "audit-1",
        sub_id: { format: "opaque", id: "user-3" },
        events: { [SESSION_REVOKED]: {} },
      })),
      subject: () => "user-3",
      onEvent: { "session-revoked": () => undefined },
    });
    receiver.on("event", (event) => {
      events.push(event.type);
    });
    await receiver.push(setRequest("set-audit"));
    expect(events).toStrictEqual(["session-revoked"]);
  });
});

describe("replay claim", () => {
  it("claims atomically in memoryReplayStore and releases on request", async () => {
    const store = memoryReplayStore();
    expect(await store.claim?.("k", Date.now() / 1000 + 60)).toBe(true);
    expect(await store.claim?.("k", Date.now() / 1000 + 60)).toBe(false);
    expect(await store.seen("k")).toBe(true);
    await store.release?.("k");
    expect(await store.claim?.("k", Date.now() / 1000 + 60)).toBe(true);
  });

  it("dispatches one of two concurrent deliveries of the same SET", async () => {
    let calls = 0;
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "race-1",
        sub_id: { format: "opaque", id: "user-1" },
        events: { [SESSION_REVOKED]: {} },
      })),
      subject: () => "user-1",
      onEvent: {
        "session-revoked": async () => {
          calls += 1;
          await new Promise((resolve) => {
            setTimeout(resolve, 5);
          });
        },
      },
    });
    const responses = await Promise.all([
      receiver.push(setRequest("set-race")),
      receiver.push(setRequest("set-race")),
    ]);
    expect(responses.map((response) => response.status)).toStrictEqual([
      202, 202,
    ]);
    expect(calls).toBe(1);
  });

  it("namespaces replay keys by issuer when receivers share a store", async () => {
    const replay = memoryReplayStore();
    const seen: string[] = [];
    function receiverFor(issuer: string) {
      return createPermDock(policy, {
        issuer,
        audience: AUDIENCE,
        replay,
        verifier: verifier(() => ({
          iss: issuer,
          iat: NOW,
          jti: "shared-jti",
          sub_id: { format: "opaque", id: "user-1" },
          events: { [SESSION_REVOKED]: {} },
        })),
        subject: () => `user@${issuer}`,
        onEvent: {
          "session-revoked": ({ subject }) => {
            seen.push(subject.id);
          },
        },
      }).receiver;
    }
    const a = receiverFor("https://a.example.com");
    const b = receiverFor("https://b.example.com");
    const { status } = await a.push(setRequest("set-a"));
    expect(status).toBe(202);
    expect((await b.push(setRequest("set-b"))).status).toBe(202);
    expect(seen).toStrictEqual([
      "user@https://a.example.com",
      "user@https://b.example.com",
    ]);
  });

  it("re-dispatches only the events that failed when a SET is retried", async () => {
    const calls: string[] = [];
    let failCredential = true;
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "multi-1",
        sub_id: { format: "opaque", id: "user-1" },
        events: { [SESSION_REVOKED]: {}, [CREDENTIAL_CHANGE]: {} },
      })),
      subject: () => "user-1",
      onEvent: {
        "session-revoked": () => {
          calls.push("session-revoked");
        },
        "credential-change": () => {
          calls.push("credential-change");
          if (failCredential) {
            failCredential = false;
            throw new Error("transient");
          }
        },
      },
    });
    const { status } = await receiver.push(setRequest("set-multi"));
    expect(status).toBe(500);
    expect((await receiver.push(setRequest("set-multi"))).status).toBe(202);
    expect((await receiver.push(setRequest("set-multi"))).status).toBe(202);
    expect(calls).toStrictEqual([
      "session-revoked",
      "credential-change",
      "credential-change",
    ]);
  });

  it("keeps working with a store that has only seen and remember", async () => {
    const keys = new Set<string>();
    let calls = 0;
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      replay: {
        seen: (key) => keys.has(key),
        remember: (key) => {
          keys.add(key);
        },
      },
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "legacy-1",
        sub_id: { format: "opaque", id: "user-1" },
        events: { [SESSION_REVOKED]: {} },
      })),
      subject: () => "user-1",
      onEvent: {
        "session-revoked": () => {
          calls += 1;
        },
      },
    });
    const { status } = await receiver.push(setRequest("set-legacy"));
    expect(status).toBe(202);
    expect((await receiver.push(setRequest("set-legacy"))).status).toBe(202);
    expect(calls).toBe(1);
  });
});

describe("revocations", () => {
  function claimsFor(event: string, jti: string) {
    return (): Record<string, unknown> => ({
      iss: ISSUER,
      aud: AUDIENCE,
      iat: NOW,
      jti,
      sub_id: { format: "iss_sub", iss: ISSUER, sub: "user-1" },
      events: { [event]: { event_timestamp: 1_700_000_100, sid: "sess-1" } },
    });
  }

  it("publishes session-revoked and changed after a successful dispatch", async () => {
    const feed = memoryRevocationFeed();
    const seen: unknown[] = [];
    feed.subscribe((event) => {
      seen.push(event);
    });
    const receiverFor = (event: string, jti: string) =>
      createPermDock(policy, {
        issuer: ISSUER,
        audience: AUDIENCE,
        verifier: verifier(claimsFor(event, jti)),
        subject: (setSubject) =>
          setSubject.format === "iss_sub" ? String(setSubject["sub"]) : null,
        revocations: feed,
      }).receiver;
    await receiverFor(SESSION_REVOKED, "r-1").push(setRequest("set-a"));
    await receiverFor(CREDENTIAL_CHANGE, "r-2").push(setRequest("set-b"));
    await receiverFor(UNKNOWN_EVENT, "r-3").push(setRequest("set-c"));
    expect(seen).toStrictEqual([
      { principal: "user-1", session: "sess-1", kind: "session-revoked" },
      { principal: "user-1", kind: "changed" },
    ]);
  });

  it("publishes nothing when the handler fails", async () => {
    const feed = memoryRevocationFeed();
    const seen: unknown[] = [];
    feed.subscribe((event) => {
      seen.push(event);
    });
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(claimsFor(SESSION_REVOKED, "r-4")),
      subject: () => "user-1",
      revocations: feed,
      onEvent: {
        "session-revoked": () => {
          throw new Error("down");
        },
      },
    });
    const response = await receiver.push(setRequest("set-d"));
    expect(response.status).toBe(500);
    expect(seen).toStrictEqual([]);
  });

  it.each([
    "account-disabled",
    "account-purged",
    "credential-compromise",
    "identifier-recycled",
  ])("ends every session and cancels approvals on RISC %s", async (name) => {
    const feed = memoryRevocationFeed();
    const seen: unknown[] = [];
    feed.subscribe((event) => {
      seen.push(event);
    });
    const store = memoryApprovalStore();
    const now = Temporal.Now.instant();
    void store.create({
      v: 1,
      id: `apr-${name}`,
      token: `pd1.${name}`,
      permission: "post.delete",
      scope: "post:delete",
      resource: { type: "post", id: "1" },
      subject: {
        principal: { id: "user-1", roles: ["member"] },
        session: "sess-other",
      },
      detail: "pending",
      createdAt: now.toString(),
      expiresAt: now.add({ minutes: 1 }).toString(),
      status: "pending",
    });
    const handled: string[] = [];
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(claimsFor(`${RISC}${name}`, `risc-${name}`)),
      subject: (setSubject) =>
        setSubject.format === "iss_sub" ? String(setSubject["sub"]) : null,
      revocations: feed,
      approvals: store,
      onEvent: {
        [name]: ({ type }: { type: string }) => {
          handled.push(type);
        },
      },
    });
    expect((await receiver.push(setRequest(`set-${name}`))).status).toBe(202);
    expect(handled).toStrictEqual([name]);
    expect(seen).toStrictEqual([
      { principal: "user-1", kind: "session-revoked" },
    ]);
    expect((await store.get(`pd1.${name}`))?.status).toBe("rejected");
  });

  it.each([
    "account-enabled",
    "identifier-changed",
    "account-credential-change-required",
  ])(
    "revalidates on RISC %s, and neither revokes nor restores anything",
    async (name) => {
      const feed = memoryRevocationFeed();
      const seen: unknown[] = [];
      feed.subscribe((event) => {
        seen.push(event);
      });
      const cancelled: unknown[] = [];
      const { receiver } = createPermDock(policy, {
        issuer: ISSUER,
        audience: AUDIENCE,
        verifier: verifier(claimsFor(`${RISC}${name}`, `risc-${name}`)),
        subject: () => "user-1",
        revocations: feed,
        approvals: memoryApprovalStore(),
      });
      receiver.on("event", (event) => {
        if (event.type === "approvals-cancelled") cancelled.push(event);
      });
      expect((await receiver.push(setRequest(`set-${name}`))).status).toBe(202);
      expect(seen).toStrictEqual([{ principal: "user-1", kind: "changed" }]);
      expect(cancelled).toStrictEqual([]);
    },
  );
});

describe("stream verification", () => {
  const VERIFICATION =
    "https://schemas.openid.net/secevent/ssf/event-type/verification";

  it("hands the echoed state to the verification handler without a subject", async () => {
    const states: unknown[] = [];
    const audit: unknown[] = [];
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        aud: AUDIENCE,
        iat: NOW,
        jti: "verify-1",
        sub_id: { format: "opaque", id: "stream-1" },
        events: { [VERIFICATION]: { state: "abc" } },
      })),
      subject: () => null,
      onEvent: {
        verification: (input) => {
          states.push(input);
        },
      },
    });
    receiver.on("event", (event) => {
      audit.push({ type: event.type, state: event.state });
    });
    const { status } = await receiver.push(setRequest("set-verify"));
    expect(status).toBe(202);
    expect(states).toStrictEqual([
      { state: "abc", jti: "verify-1", issuer: ISSUER },
    ]);
    expect(audit).toStrictEqual([{ type: "verification", state: "abc" }]);
  });

  it("acknowledges a verification event with no handler", async () => {
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "verify-2",
        events: { [VERIFICATION]: {} },
      })),
      subject: () => null,
    });
    const { status } = await receiver.push(setRequest("set-verify-2"));
    expect(status).toBe(202);
  });

  it("answers 500 when the verification handler throws", async () => {
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "verify-3",
        events: { [VERIFICATION]: { state: "x" } },
      })),
      subject: () => null,
      onEvent: {
        verification: () => {
          throw new Error("down");
        },
      },
    });
    const { status } = await receiver.push(setRequest("set-verify-3"));
    expect(status).toBe(500);
  });

  it("answers 500 to a logout whose handler throws", async () => {
    const { receiver } = createPermDock(policy, {
      issuer: ISSUER,
      audience: AUDIENCE,
      verifier: verifier(() => ({
        iss: ISSUER,
        iat: NOW,
        jti: "logout-fail",
        sub: "user-9",
        sid: "sess-9",
        events: { [BACKCHANNEL_LOGOUT_EVENT]: {} },
      })),
      subject: (setSubject) => String(setSubject["sub"]),
      onEvent: {
        "session-revoked": () => {
          throw new Error("down");
        },
      },
    });
    const { status } = await receiver.logout(logoutRequest("logout-fail"));
    expect(status).toBe(500);
  });
});
