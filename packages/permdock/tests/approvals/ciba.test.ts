import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createHash } from "node:crypto";
import { beforeAll, describe, expect, it } from "vitest";

import type {
  ApprovalRequest,
  CibaApprovalOptions,
  CibaConfirmation,
} from "../../src/approvals/index.ts";
import type { Subject } from "../../src/core/subject.ts";

import {
  cibaAuthenticationRequest,
  memoryApprovalStore,
  resolveCibaApproval,
} from "../../src/approvals/index.ts";
import { user } from "../../src/core/approvers.ts";
import { joseTokenVerifier, memoryReplayStore } from "../../src/jwt/index.ts";

const OP = "https://login.example.com";
const CLIENT = "backoffice";
const AUTH_REQ_ID = "1c266114-a1be-4252-8ad1-04986c5b9ac1";
const AUTH_REQ_ID_CLAIM = "urn:openid:params:jwt:claim:auth_req_id";
const RT_HASH_CLAIM = "urn:openid:params:jwt:claim:rt_hash";
const NOW = Math.floor(Date.now() / 1000);

let privateKey: CryptoKey;
let verifier: CibaApprovalOptions["verifier"];

function request(overrides: Partial<ApprovalRequest> = {}): ApprovalRequest {
  return {
    v: 1,
    id: "apr_ciba",
    token: "pd1.ciba",
    permission: "payment.send",
    scope: "payment:send",
    resource: { type: "payment", id: "p1" },
    subject: {
      principal: { id: "u_requester", roles: ["member"], tenant: "o_1" },
      actor: { id: "agent:1", kind: "agent" },
    },
    approvers: { by: user("u_cfo") },
    detail: "payment.send requires approval.",
    createdAt: new Date(NOW * 1000 - 30_000).toISOString(),
    expiresAt: new Date(NOW * 1000 + 600_000).toISOString(),
    status: "pending",
    ...overrides,
  };
}

function person(id: string): Subject {
  return {
    principal: {
      id,
      roles: [],
      memberships: [{ scope: "tenant", id: "o_1", roles: ["finance"] }],
    },
    context: {},
  };
}

function idToken(
  claims: Record<string, unknown> = {},
  issuedAt = NOW,
): Promise<string> {
  return new SignJWT({ sub: "u_cfo", ...claims })
    .setProtectedHeader({ alg: "ES256", kid: "op-1", typ: "JWT" })
    .setIssuer(OP)
    .setAudience(CLIENT)
    .setIssuedAt(issuedAt)
    .setExpirationTime(NOW + 300)
    .sign(privateKey);
}

function halfHash(value: string): string {
  return createHash("sha256")
    .update(value)
    .digest()
    .subarray(0, 16)
    .toString("base64url");
}

async function confirm(
  tokens: CibaConfirmation["tokens"],
  options: Partial<CibaApprovalOptions> = {},
  stored: ApprovalRequest = request(),
): Promise<ApprovalRequest> {
  const store = memoryApprovalStore();
  await store.create(stored);
  return resolveCibaApproval(
    store,
    { token: stored.token, authReqId: AUTH_REQ_ID, tokens },
    {
      verifier,
      issuer: OP,
      clientId: CLIENT,
      delivery: "poll",
      subject: (claims) => person(claims.sub),
      ...options,
    },
  );
}

const unauthenticated = { code: "approver-unauthenticated" };

describe(resolveCibaApproval, () => {
  beforeAll(async () => {
    const pair = await generateKeyPair("ES256", { extractable: true });
    ({ privateKey } = pair);
    verifier = joseTokenVerifier({
      jwks: { keys: [{ ...(await exportJWK(pair.publicKey)), kid: "op-1" }] },
      issuer: OP,
    });
  });

  it("refuses a missing, foreign or unverifiable ID token", async () => {
    await expect(confirm({})).rejects.toMatchObject(unauthenticated);
    await expect(confirm({ id_token: "a.b.c" })).rejects.toMatchObject(
      unauthenticated,
    );
    await expect(
      confirm({ id_token: await idToken() }, { clientId: "another-client" }),
    ).rejects.toMatchObject(unauthenticated);
  });

  it("refuses an ID token issued before the approval was asked for", async () => {
    await expect(
      confirm({ id_token: await idToken({}, NOW - 120) }),
    ).rejects.toMatchObject(unauthenticated);
  });

  it("refuses the actor, the requester and a person who is not an approver", async () => {
    await expect(
      confirm({ id_token: await idToken({ sub: "agent:1" }) }),
    ).rejects.toMatchObject({ code: "approver-is-actor" });
    await expect(
      confirm({ id_token: await idToken({ sub: "u_requester" }) }),
    ).rejects.toMatchObject({ code: "approver-is-principal" });
    await expect(
      confirm({ id_token: await idToken({ sub: "u_other" }) }),
    ).rejects.toMatchObject({ code: "approver-not-eligible" });
  });

  it("refuses a verified subject the app does not know, or cannot load", async () => {
    const id_token = await idToken();
    await expect(
      confirm({ id_token }, { subject: () => null }),
    ).rejects.toMatchObject(unauthenticated);
    await expect(
      confirm(
        { id_token },
        {
          subject: () => {
            throw new Error("directory is down");
          },
        },
      ),
    ).rejects.toMatchObject(unauthenticated);
  });

  it("refuses an acr the app does not accept", async () => {
    const acr = ["urn:example:phrh"];
    await expect(
      confirm({ id_token: await idToken() }, { acr }),
    ).rejects.toMatchObject(unauthenticated);
    await expect(
      confirm({ id_token: await idToken({ acr: "urn:example:pwd" }) }, { acr }),
    ).rejects.toMatchObject(unauthenticated);
    await expect(
      confirm(
        { id_token: await idToken({ acr: "urn:example:phrh" }) },
        { acr },
      ),
    ).resolves.toMatchObject({ status: "approved" });
  });

  it("refuses a poll response whose ID token names another request", async () => {
    await expect(
      confirm({ id_token: await idToken({ [AUTH_REQ_ID_CLAIM]: "other" }) }),
    ).rejects.toMatchObject(unauthenticated);
  });

  describe("with a replay store", () => {
    const other = { id: "apr_two", token: "pd1.two" };
    const eligible = { approvers: { by: user("u_cfo") } };

    it.each(["poll", "ping"] as const)(
      "approves one request per ID token in %s mode",
      async (delivery) => {
        const options = { delivery, replay: memoryReplayStore() };
        const id_token = await idToken();
        await expect(confirm({ id_token }, options)).resolves.toMatchObject({
          status: "approved",
        });
        await expect(
          confirm({ id_token }, options, request({ ...other, ...eligible })),
        ).rejects.toMatchObject(unauthenticated);
        await expect(
          confirm({ id_token: await idToken({ jti: "2" }) }, options),
        ).resolves.toMatchObject({ status: "approved" });
      },
    );

    it("knows the token by what was signed, not by its signature", async () => {
      const replay = memoryReplayStore();
      const trusting: CibaApprovalOptions["verifier"] = {
        verify: () =>
          Promise.resolve({
            ok: true,
            header: { alg: "ES256" },
            claims: {
              iss: OP,
              aud: CLIENT,
              sub: "u_cfo",
              iat: NOW,
              exp: NOW + 300,
            },
          }),
      };
      const options = { replay, verifier: trusting };
      await confirm({ id_token: "h.p.one" }, options);
      await expect(
        confirm({ id_token: "h.p.two" }, options, request(other)),
      ).rejects.toMatchObject(unauthenticated);
    });

    it("keeps the token usable when somebody else's request refuses it", async () => {
      const options = { replay: memoryReplayStore() };
      const id_token = await idToken();
      await expect(
        confirm(
          { id_token },
          options,
          request({ ...other, approvers: { by: user("u_ceo") } }),
        ),
      ).rejects.toMatchObject({ code: "approver-not-eligible" });
      await expect(confirm({ id_token }, options)).resolves.toMatchObject({
        status: "approved",
      });
    });
  });

  it("approves as the person who confirmed", async () => {
    await expect(
      confirm({ id_token: await idToken(), access_token: "at" }),
    ).resolves.toMatchObject({
      status: "approved",
      resolvedBy: "u_cfo",
      approvals: [{ by: "u_cfo" }],
    });
  });

  it("approves as a delegate with the delegation recorded", async () => {
    await expect(
      confirm(
        { id_token: await idToken({ sub: "u_cover" }) },
        {
          approvalDelegations: {
            delegationsFor: () => [
              {
                id: "del_1",
                delegator: "u_cfo",
                delegate: "u_cover",
                from: new Date(NOW * 1000 - 60_000).toISOString(),
                until: new Date(NOW * 1000 + 60_000).toISOString(),
              },
            ],
          },
          subjectFor: (id) => person(id),
        },
      ),
    ).resolves.toMatchObject({
      approvals: [{ by: "u_cover", onBehalfOf: "u_cfo", delegation: "del_1" }],
    });
  });

  it("fails for an unknown approval", async () => {
    await expect(
      resolveCibaApproval(
        memoryApprovalStore(),
        { token: "pd1.none", authReqId: AUTH_REQ_ID, tokens: {} },
        {
          verifier,
          issuer: OP,
          clientId: CLIENT,
          delivery: "poll",
          subject: () => null,
        },
      ),
    ).rejects.toMatchObject({ code: "approval-not-found" });
  });

  describe("in push mode", () => {
    const push = { delivery: "push" } as const;
    const tokens = { auth_req_id: AUTH_REQ_ID, access_token: "at-1" };
    const bound = {
      [AUTH_REQ_ID_CLAIM]: AUTH_REQ_ID,
      at_hash: halfHash("at-1"),
    };

    it.each([
      ["no binding claims", {}, tokens],
      [
        "another auth_req_id claim",
        { ...bound, [AUTH_REQ_ID_CLAIM]: "x" },
        tokens,
      ],
      ["another callback id", bound, { ...tokens, auth_req_id: "x" }],
      ["another access token", bound, { ...tokens, access_token: "at-2" }],
      ["no access token", bound, { auth_req_id: AUTH_REQ_ID }],
      ["an unbound refresh token", bound, { ...tokens, refresh_token: "rt-1" }],
    ])("refuses %s", async (_name, claims, delivered) => {
      await expect(
        confirm({ ...delivered, id_token: await idToken(claims) }, push),
      ).rejects.toMatchObject(unauthenticated);
    });

    it("approves when every delivered token is bound", async () => {
      await expect(
        confirm(
          {
            ...tokens,
            refresh_token: "rt-1",
            id_token: await idToken({
              ...bound,
              [RT_HASH_CLAIM]: halfHash("rt-1"),
            }),
          },
          push,
        ),
      ).resolves.toMatchObject({ status: "approved" });
    });
  });
});

describe(cibaAuthenticationRequest, () => {
  const now = { epochMilliseconds: NOW * 1000 };

  it("refuses a request nobody can approve any more", () => {
    expect(() =>
      cibaAuthenticationRequest(request({ status: "rejected" })),
    ).toThrow(expect.objectContaining({ code: "approval-not-pending" }));
    expect(() =>
      cibaAuthenticationRequest(
        request({ expiresAt: new Date(NOW * 1000 - 1).toISOString() }),
        { now },
      ),
    ).toThrow(expect.objectContaining({ code: "approval-expired" }));
  });

  it("names the action in plain text and expires with the request", () => {
    expect(
      cibaAuthenticationRequest(
        request({ resource: { type: "payment", id: "p1‮\n" } }),
        { now, acrValues: ["phrh"] },
      ),
    ).toStrictEqual({
      scope: "openid",
      binding_message: "Approve payment.send p1",
      requested_expiry: 600,
      acr_values: "phrh",
    });
  });
});
