import { describe, expect, it } from "vitest";

import type { DecisionEvent } from "../../src/core/event-types.ts";

import { accessToOcsf, toOcsf } from "../../src/core/ocsf.ts";

const base: DecisionEvent = {
  type: "decision",
  at: "2026-09-28T10:00:00.000Z",
  outcome: "denied",
  permission: "post.delete",
  scope: "post:delete",
  resource: { type: "post", id: "p_1" },
  subject: {
    principal: { id: "u_1", roles: ["member"], tenant: "acme" },
    actor: { id: "agent_1", kind: "agent" },
  },
  tenant: "acme",
  denials: [
    { role: "member", reason: "no-grant" },
    { role: null, reason: "condition" },
  ],
  trusted: true,
  call: "adapter",
  adapter: "mcp",
};

describe(toOcsf, () => {
  it("maps a denial onto Authorize Session", () => {
    expect(toOcsf(base)).toStrictEqual({
      class_uid: 3003,
      category_uid: 3,
      activity_id: 1,
      type_uid: 300301,
      severity_id: 1,
      time: Date.parse("2026-09-28T10:00:00.000Z"),
      status_id: 2,
      status: "Failure",
      status_detail: "no-grant,condition",
      message: "post.delete denied",
      privileges: ["post.delete"],
      user: { uid: "u_1" },
      actor: { user: { uid: "u_1" }, application: { uid: "agent_1" } },
      ai_agent: { uid: "agent_1" },
      ai_status: { permission_result_id: 2, permission_result: "Denied" },
      metadata: {
        version: "1.10.0",
        profiles: ["ai_operation"],
        product: {
          name: "PermDock",
          vendor_name: "PermDock",
          feature: { name: "mcp" },
        },
        tenant_uid: "acme",
      },
      unmapped: {
        outcome: "denied",
        scope: "post:delete",
        resource: { type: "post", id: "p_1" },
        call: "adapter",
      },
    });
  });

  it("maps granted, approval-required and anonymous events", () => {
    const { denials: _denials, ...undenied } = base;
    const granted = toOcsf({
      ...undenied,
      outcome: "granted",
      subject: { principal: null },
      matched: { role: "admin", permission: "post.delete" },
    });
    expect(granted?.status_id).toBe(1);
    expect(granted?.status_detail).toBeUndefined();
    expect(granted?.user).toStrictEqual({ name: "anonymous" });
    expect(granted?.unmapped.role).toBe("admin");
    const pending = toOcsf({
      ...base,
      outcome: "approval-required",
      token: "tok_1",
      phase: "requested",
    });
    expect(pending?.status_id).toBe(99);
    expect(pending?.status).toBe("Approval Required");
    expect(pending?.status_detail).toBe("approval-required");
    expect(pending?.metadata.correlation_uid).toBe("tok_1");
    expect(JSON.parse(JSON.stringify(pending))).toStrictEqual(pending);
  });

  it("drops an event whose time does not parse", () => {
    expect(toOcsf({ ...base, at: "not a date" })).toBeUndefined();
  });

  it("drops an empty detail and names an anonymous actor by app only", () => {
    const event = toOcsf({
      ...base,
      denials: [],
      subject: { principal: null, actor: { id: "agent_1", kind: "agent" } },
    });
    expect(event?.status_detail).toBeUndefined();
    expect(event?.actor).toStrictEqual({ application: { uid: "agent_1" } });
  });

  it("names the credential an agent acted with as its delegation", () => {
    const event = toOcsf({
      ...base,
      subject: {
        ...base.subject,
        credential: { id: "key_1", kind: "user" },
        delegation: { scope: "post:read post:update" },
      },
    });
    expect(event).toMatchObject({
      ai_agent: { uid: "agent_1" },
      delegation: { uid: "key_1", scopes: ["post:read", "post:update"] },
    });
  });

  it.each(["mcp-client", "support", "job"])(
    "leaves the ai_operation profile off for a %s actor",
    (kind) => {
      const event = toOcsf({
        ...base,
        subject: {
          principal: base.subject.principal,
          actor: { id: "a_1", kind },
          credential: { id: "key_1", kind: "user" },
        },
      });
      expect(event?.actor?.application).toStrictEqual({ uid: "a_1" });
      expect(event).not.toHaveProperty("ai_agent");
      expect(event).not.toHaveProperty("delegation");
      expect(event?.metadata).not.toHaveProperty("profiles");
    },
  );

  it("maps an outcome it does not know to Unknown", () => {
    // SAFETY: a forged outcome, as a sink could receive from a newer producer.
    const forged = { ...base, outcome: "maybe" } as unknown as DecisionEvent;
    const event = toOcsf(forged);
    expect({ id: event?.status_id, status: event?.status }).toStrictEqual({
      id: 0,
      status: "Unknown",
    });
  });
});

describe(accessToOcsf, () => {
  const access = {
    type: "access",
    at: "2026-09-28T10:00:00.000Z",
    source: "support",
    operation: "started",
    tenant: "acme",
    principal: { id: "vendor_1" },
    via: "support",
    roles: ["admin"],
  } as const;

  it("enables on start and disables on end or revoke, always high severity", () => {
    const started = accessToOcsf({
      ...access,
      actor: { id: "owner_1", kind: "user" },
      grantedBy: "owner_1",
      reason: "ticket 42",
    });
    expect(started).toMatchObject({
      class_uid: 3007,
      activity_id: 4,
      type_uid: 300704,
      severity_id: 4,
      time: Date.parse(access.at),
      user: { uid: "vendor_1" },
      actor: { user: { uid: "owner_1" } },
      metadata: { tenant_uid: "acme" },
      unmapped: {
        operation: "started",
        grantedBy: "owner_1",
        reason: "ticket 42",
      },
    });
    for (const operation of ["ended", "revoked"] as const) {
      const ended = accessToOcsf({ ...access, operation });
      expect({ operation, ended }).toMatchObject({
        operation,
        ended: { activity_id: 5, type_uid: 300705 },
      });
      expect(ended?.actor).toBeUndefined();
    }
  });

  it("drops an access event whose time does not parse", () => {
    expect(accessToOcsf({ ...access, at: "never" })).toBeUndefined();
  });
});
