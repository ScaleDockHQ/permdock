import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  HIDDEN_FIELD,
  isHiddenField,
  markHiddenFields,
} from "../../src/agent/index.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  deny,
  getPermDockSync,
  resource,
  role,
} from "../../src/index.ts";
import { markHiddenFields as mcpMarkHiddenFields } from "../../src/mcp/index.ts";
import { unsigned } from "../fixtures/snapshots.ts";

const Employee = z.object({
  id: z.string(),
  name: z.string(),
  salary: z.number(),
  iban: z.string(),
});

const permissions = definePermissions({
  employee: resource(Employee, { id: "id", actions: ["read"] }),
});

const row = { id: "e1", name: "Ada", salary: 5200, iban: "NL00BANK0123456789" };

function instanceFor(roles: readonly string[]) {
  const policy = definePolicy(permissions, {
    roles: [
      role("manager", [
        allow(permissions.employee.read),
        deny(permissions.employee.read, { fields: ["iban"] }),
      ]),
      role("colleague", [
        allow(permissions.employee.read, { fields: ["id", "name"] }),
      ]),
      role("guest", []),
    ],
    subject: () => ({ id: "u1", roles: [...roles] }),
  });
  return getPermDockSync(policy, { id: "u1" });
}

describe(markHiddenFields, () => {
  it("keeps every field and marks the ones a field grant hides", () => {
    expect(
      markHiddenFields(
        instanceFor(["colleague"]),
        permissions.employee.read,
        row,
      ),
    ).toStrictEqual({
      id: "e1",
      name: "Ada",
      salary: HIDDEN_FIELD,
      iban: HIDDEN_FIELD,
    });
  });

  it("marks a field a field deny hides under an unrestricted allow", () => {
    const marked = markHiddenFields(
      instanceFor(["manager"]),
      permissions.employee.read,
      row,
    );
    expect(marked).toStrictEqual({ ...row, iban: HIDDEN_FIELD });
    expect(Object.isFrozen(marked)).toBe(true);
    expect(isHiddenField(marked?.iban)).toBe(true);
    expect(isHiddenField(marked?.salary)).toBe(false);
  });

  it("answers null for a row the subject may not read", () => {
    expect(
      markHiddenFields(instanceFor(["guest"]), permissions.employee.read, row),
    ).toBeNull();
  });

  it("answers null when the instance throws", () => {
    const throwing = {
      can: () => {
        throw new Error("broken");
      },
      pick: () => ({}),
    };
    expect(
      markHiddenFields(throwing, permissions.employee.read, row),
    ).toBeNull();
  });

  it("works on an instance built from a snapshot", () => {
    const server = instanceFor(["colleague"]);
    const client = fromSnapshot(unsigned(server.snapshot()));
    expect(
      markHiddenFields(client, permissions.employee.read, row),
    ).toStrictEqual({
      id: "e1",
      name: "Ada",
      salary: HIDDEN_FIELD,
      iban: HIDDEN_FIELD,
    });
  });

  it("is the same function on permdock/mcp", () => {
    expect(mcpMarkHiddenFields).toBe(markHiddenFields);
  });
});

describe(isHiddenField, () => {
  it("recognises the marker after a JSON round trip and nothing else", () => {
    expect(isHiddenField(JSON.parse(JSON.stringify(HIDDEN_FIELD)))).toBe(true);
    expect(isHiddenField({ hidden: true, value: 1 })).toBe(false);
    expect(isHiddenField({ hidden: "true" })).toBe(false);
    expect(isHiddenField(null)).toBe(false);
    expect(isHiddenField([true])).toBe(false);
  });
});
