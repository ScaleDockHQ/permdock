import { describe, expect, it } from "vitest";

import type { Delegation } from "../../src/core/subject.ts";
import type { DelegationNeed } from "../../src/jwt/delegation-request.ts";

import { getPermDockSync } from "../../src/core/permdock.ts";
import { definePermissions, resource } from "../../src/index.ts";
import { delegationRequest } from "../../src/jwt/delegation-request.ts";
import {
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

const SUBJECT = { token: "user-token", type: "access_token" } as const;
const ACTOR = { token: "agent-token", type: "jwt" } as const;

const withDelegation = (delegation: Delegation) =>
  getPermDockSync(policy, memberUser, {
    actor: { id: "agent-1", kind: "mcp-client" },
    delegation,
  });

describe(delegationRequest, () => {
  it("refuses an empty list, which would ask for the server's default scope", () => {
    expect(() => delegationRequest([])).toThrow("needs a permission");
  });

  it("refuses an interactiveOnly permission, which no token can delegate", () => {
    const locked = definePermissions({
      account: resource({
        actions: { read: {}, close: { interactiveOnly: true } },
      }),
    });
    expect(() => delegationRequest([locked.account.close])).toThrow(
      "interactiveOnly",
    );
  });

  it("refuses a resource id on a collection action", () => {
    expect(() =>
      delegationRequest([{ permission: permissions.post.create, id: "p1" }]),
    ).toThrow("cannot be limited");
  });

  it.each([undefined, null, "", 7, ["post_1"]])(
    "refuses the id %j, which would widen the need to every row",
    (id) => {
      const need = { permission: permissions.post.update, id };
      // SAFETY: a JavaScript caller can pass any id.
      expect(() => delegationRequest([need as DelegationNeed])).toThrow(
        "has no resource id",
      );
    },
  );

  it("refuses a need whose id has another name", () => {
    const need = { permission: permissions.post.update, identifier: "post_1" };
    // SAFETY: a JavaScript caller can misspell the member.
    expect(() =>
      delegationRequest([need as unknown as DelegationNeed]),
    ).toThrow("has no resource id");
  });

  it("never widens a need for one resource into a scope", () => {
    const request = delegationRequest([
      permissions.post.read,
      { permission: permissions.post.update, id: "post_1" },
    ]);
    expect(request.scopes).toBeUndefined();
    expect(() =>
      request.tokenExchange({ subject: SUBJECT, carrier: "scope" }),
    ).toThrow("use authorization_details");
    expect(request.tokenExchange({ subject: SUBJECT }).get("scope")).toBeNull();
  });

  it("asks for exactly what delegation checks later", () => {
    const request = delegationRequest([permissions.post.update]);
    expect(request.scopes).toStrictEqual(["post:update"]);
    for (const delegation of [
      request.delegation,
      { authorizationDetails: request.authorizationDetails },
      { access: request.access },
    ]) {
      const permdock = withDelegation(delegation);
      expect(permdock.can(permissions.post.read, ownPost)).toBe(false);
      expect(permdock.can(permissions.post.update, otherPost)).toBe(false);
      expect(permdock.can(permissions.post.update, ownPost)).toBe(true);
    }
  });

  it("limits a need to its one resource in every form", () => {
    const request = delegationRequest(
      [{ permission: permissions.post.update, id: ownPost.id }],
      { accessTypes: "https://api.example.com/types/" },
    );
    expect(request.access).toStrictEqual([
      {
        type: "https://api.example.com/types/post",
        actions: ["update"],
        identifier: ownPost.id,
      },
    ]);
    const another = { ...ownPost, id: "post_other" };
    for (const delegation of [request.delegation, { access: request.access }]) {
      const permdock = withDelegation(delegation);
      expect(permdock.can(permissions.post.update, another)).toBe(false);
      expect(permdock.can(permissions.post.update, ownPost)).toBe(true);
    }
  });

  it("groups the actions of one resource and removes duplicates", () => {
    const { authorizationDetails, scopes } = delegationRequest([
      permissions.post.update,
      permissions.post.read,
      permissions.post.update,
    ]);
    expect(authorizationDetails).toStrictEqual([
      { type: "post", actions: ["read", "update"] },
    ]);
    expect(scopes).toStrictEqual(["post:read", "post:update"]);
  });

  it("builds the RFC 8693 request, with actor_token_type only beside an actor_token", () => {
    const request = delegationRequest([permissions.post.update]);
    const alone = request.tokenExchange({ subject: SUBJECT });
    expect(alone.has("actor_token")).toBe(false);
    expect(alone.has("actor_token_type")).toBe(false);
    const body = request.tokenExchange({
      subject: SUBJECT,
      actor: ACTOR,
      resource: ["https://a.example.com", "https://b.example.com"],
      requestedTokenType: "urn:ietf:params:oauth:token-type:id-jag",
    });
    expect([...body]).toStrictEqual([
      ["grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"],
      ["resource", "https://a.example.com"],
      ["resource", "https://b.example.com"],
      ["scope", "post:update"],
      ["requested_token_type", "urn:ietf:params:oauth:token-type:id-jag"],
      ["subject_token", "user-token"],
      ["subject_token_type", "urn:ietf:params:oauth:token-type:access_token"],
      ["actor_token", "agent-token"],
      ["actor_token_type", "urn:ietf:params:oauth:token-type:jwt"],
    ]);
  });

  it("sends authorization_details as JSON", () => {
    const body = delegationRequest([permissions.post.update]).tokenExchange({
      subject: SUBJECT,
      audience: "billing",
      carrier: "authorization_details",
    });
    expect(body.get("audience")).toBe("billing");
    expect(JSON.parse(body.get("authorization_details") ?? "")).toStrictEqual([
      { type: "post", actions: ["update"] },
    ]);
  });
});
