import { describe, expect, test } from "vitest";

import type { Definition } from "../../lib/playground/definition";

import { evaluateDefinition } from "../../lib/playground/evaluate";
import {
  DEFAULT_PRESET,
  PRESETS,
  presetText,
} from "../../lib/playground/presets";

function withChange(change: (definition: Definition) => Definition): string {
  return JSON.stringify(
    change(structuredClone(DEFAULT_PRESET.definition)),
    null,
    2,
  );
}

function diagnosticsOf(text: string) {
  const result = evaluateDefinition(text);
  return result.diagnostics.map((item) => ({
    source: item.source,
    path: item.path,
    message: item.message,
    at: text.slice(item.start, item.end).split("\n")[0],
    line: item.line,
  }));
}

describe(evaluateDefinition, () => {
  test.each(PRESETS.map((preset) => [preset.id, preset] as const))(
    "builds the %s preset without problems",
    (_id, preset) => {
      const result = evaluateDefinition(presetText(preset));
      expect(result.diagnostics).toStrictEqual([]);
      expect(result.ok).toBe(true);
    },
  );

  test("answers each persona with can() on the sample row", () => {
    const result = evaluateDefinition(presetText(DEFAULT_PRESET));
    if (!result.ok) {
      throw new Error("the default preset failed");
    }
    const cells = Object.fromEntries(
      result.access.rows.map((row) => [row.permission, row.cells]),
    );
    expect(cells["invoice.update"]).toStrictEqual({
      owner: "granted",
      member: "granted",
      viewer: "denied",
      outsider: "denied",
      anon: "denied",
    });
    expect(cells["invoice.delete"]?.["owner"]).toBe("granted");
    expect(cells["invoice.delete"]?.["member"]).toBe("denied");
  });

  test("follows the row: a member may not update a sent invoice", () => {
    const text = withChange((definition) => ({
      ...definition,
      rows: {
        invoice: { id: "inv-1", organization_id: "org-1", status: "sent" },
      },
    }));
    const result = evaluateDefinition(text);
    if (!result.ok) {
      throw new Error("the definition failed");
    }
    const update = result.access.rows.find(
      (row) => row.permission === "invoice.update",
    );
    expect(update?.cells["member"]).toBe("denied");
    expect(update?.cells["owner"]).toBe("granted");
  });

  test("points a JSON error at its line", () => {
    const text = presetText(DEFAULT_PRESET).slice(0, 40);
    const [first] = diagnosticsOf(text);
    expect(first?.source).toBe("json");
  });

  test("points a shape error at the value", () => {
    const text = withChange((definition) => ({
      ...definition,
      grants: [{ allow: "Invoice-Read", to: "owner" }],
    }));
    expect(diagnosticsOf(text)).toStrictEqual([
      {
        source: "definition",
        path: "grants.0.allow",
        message: "A permission key is resource.action, such as invoice.read.",
        at: '"Invoice-Read"',
        line:
          text.split("\n").findIndex((line) => line.includes("Invoice-Read")) +
          1,
      },
    ]);
  });

  test("names a grant whose permission the resources do not declare", () => {
    const text = withChange((definition) => ({
      ...definition,
      grants: [{ allow: "invoice.approve", to: "owner" }],
    }));
    expect(diagnosticsOf(text)).toMatchObject([
      {
        source: "permdock",
        path: "grants.0.allow",
        message: "invoice.approve is not a permission of the resources above.",
        at: '"invoice.approve"',
      },
    ]);
  });

  test("reports PermDock's own refusal of a condition on the grant", () => {
    const text = withChange((definition) => ({
      ...definition,
      grants: [
        {
          allow: "invoice.read",
          to: "owner",
          where: { status: { like: "d%" } },
        },
      ],
    }));
    const [first] = diagnosticsOf(text);
    expect(first?.source).toBe("permdock");
    expect(first?.path).toBe("grants.0");
  });

  test("names a grantee that is not a role", () => {
    const text = withChange((definition) => ({
      ...definition,
      grants: [{ allow: "invoice.read", to: "admin" }],
    }));
    expect(diagnosticsOf(text)[0]?.message).toBe(
      'to names "admin", which is not a role; use a role name, "authenticated" or "anyone".',
    );
  });

  test("shows the builder's clause check at the policy", () => {
    const text = withChange((definition) => ({
      ...definition,
      policies: [
        {
          name: "invoices_read",
          table: "public.invoices",
          command: "select",
          using: { member: "organization_id" },
          check: { member: "organization_id" },
        },
        {
          name: "invoices_write",
          table: "public.invoices",
          command: "update",
          using: { member: "organization_id" },
        },
      ],
    }));
    expect(diagnosticsOf(text)).toMatchObject([
      {
        source: "rls",
        path: "policies.0",
        message:
          "policy invoices_read: select takes no check; Postgres reads only using",
        line: text
          .split("\n")
          .findIndex((line) => line.includes('"name": "invoices_read"')),
      },
      {
        source: "rls",
        path: "policies.1",
        message:
          "policy invoices_write: update needs using and check, so an update cannot move a row out of what the user may write",
      },
    ]);
  });

  test("points a bad clause at the clause node", () => {
    const text = withChange((definition) => ({
      ...definition,
      policies: [
        {
          name: "invoices_read",
          table: "public.invoices",
          command: "select",
          using: { and: [{ eq: ["status", { sql: "true" }] }, { run: "x" }] },
        },
      ],
    }));
    expect(diagnosticsOf(text)).toMatchObject([
      {
        source: "rls",
        path: "policies.0.using.and.0.eq.1",
        message: "A value is a string, a number or a boolean.",
      },
    ]);
  });

  test("names an unknown clause operator", () => {
    const text = withChange((definition) => ({
      ...definition,
      policies: [
        {
          name: "invoices_read",
          table: "public.invoices",
          command: "select",
          using: { raw: "true; drop table invoices" },
        },
      ],
    }));
    expect(diagnosticsOf(text)[0]).toMatchObject({
      source: "rls",
      path: "policies.0.using.raw",
    });
  });

  test("keeps strings that look like code as data", () => {
    const payload = "'); drop table invoices; --";
    const text = withChange((definition) => ({
      ...definition,
      policies: [
        {
          name: "invoices_read",
          table: "public.invoices",
          command: "select",
          using: { eq: ["status", payload] },
        },
      ],
      personas: { constructor_x: { id: "${process.exit(1)}" } },
    }));
    const result = evaluateDefinition(text);
    if (!result.ok) {
      throw new Error(JSON.stringify(result.diagnostics));
    }
    expect(result.handWritten?.sql).toContain(`'''); drop table invoices; --'`);
    expect(Object.prototype).not.toHaveProperty("polluted");
  });

  test("names the field at fault in a preset policy", () => {
    const text = withChange((definition) => ({
      ...definition,
      policies: [
        {
          preset: "ownerOnly",
          table: "public.invoices",
          column: "owner_id",
          command: "select",
        },
      ],
    }));
    const [first] = diagnosticsOf(text);
    expect(first?.source).toBe("definition");
    expect(first?.path).toBe("policies.0.command");
    expect(first?.message).toMatch(/Invalid key/u);
  });

  test("refuses prototype keys anywhere in the definition", () => {
    const text = presetText(DEFAULT_PRESET).replace(
      '"rows": {',
      '"rows": {\n    "__proto__": { "polluted": true },',
    );
    expect(diagnosticsOf(text)[0]?.message).toBe(
      'The key "__proto__" is reserved.',
    );
    expect(Object.prototype).not.toHaveProperty("polluted");
  });

  test("refuses a definition over the size limit before reading it", () => {
    const resources = Object.fromEntries(
      Array.from({ length: 2000 }, (_, index) => [
        `r${String(index)}`,
        { fields: { id: "string" }, actions: ["read"] },
      ]),
    );
    const text = JSON.stringify({ ...DEFAULT_PRESET.definition, resources });
    expect(diagnosticsOf(text)[0]?.source).toBe("json");
  });

  test("evaluates the largest definition the limits allow in bounded time", () => {
    const resources = Object.fromEntries(
      Array.from({ length: 100 }, (_, index) => [
        `r${String(index)}`,
        {
          fields: { id: "string", o: "string" },
          actions: ["read"],
          tenant: { field: "o", scope: "organization" },
        },
      ]),
    );
    const grants = Array.from({ length: 200 }, (_, index) => ({
      allow: `r${String(index % 100)}.read`,
      to: ["owner", "member", "viewer"],
    }));
    const text = JSON.stringify({
      ...DEFAULT_PRESET.definition,
      resources,
      grants,
    });
    expect(text.length).toBeLessThan(32_768);
    const started = performance.now();
    const result = evaluateDefinition(text);
    expect(result.diagnostics).toStrictEqual([]);
    expect(performance.now() - started).toBeLessThan(2000);
  });
});
