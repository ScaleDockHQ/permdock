import { describe, expect, test } from "vitest";

import {
  DEFAULT_PRESET,
  PRESETS,
  presetText,
} from "../../lib/playground/presets";
import { playgroundSql } from "../../lib/playground/sql";

describe(playgroundSql, () => {
  test("generates policies, helpers and grant keys for the default preset", async () => {
    const result = await playgroundSql(presetText(DEFAULT_PRESET));
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.helpersOnly).toBe(false);
      expect(result.policies).toContain("create policy");
      expect(result.helpers.length).toBeGreaterThan(0);
      expect(result.grantKeys.length).toBeGreaterThan(0);
      for (const row of result.grantKeys) {
        expect(row.grantKey).toMatch(/\S/u);
      }
    }
  });

  test("writes only helpers when the definition has hand-written policies", async () => {
    const preset = PRESETS.find(
      (item) => item.definition.policies !== undefined,
    );
    expect(preset).toBeDefined();
    if (preset !== undefined) {
      const result = await playgroundSql(presetText(preset));
      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.helpersOnly).toBe(true);
        expect(result.policies).toBe("");
        expect(result.helpers.length).toBeGreaterThan(0);
      }
    }
  });

  test("answers with diagnostics for a definition that does not parse", async () => {
    const result = await playgroundSql("{ nope");
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.diagnostics[0]?.source).toBe("json");
    }
  });

  test("checks the rls options before the generator runs", async () => {
    const definition = structuredClone(DEFAULT_PRESET.definition);
    const result = await playgroundSql(
      JSON.stringify({ ...definition, rls: { idSet: "nope" } }),
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.diagnostics[0]).toMatchObject({
        source: "definition",
        path: "rls.idSet",
      });
    }
  });

  test("generates SQL for the largest definition the limits allow in bounded time", async () => {
    const resources = Object.fromEntries(
      Array.from({ length: 80 }, (_, index) => [
        `r${String(index)}`,
        {
          table: `public.r${String(index)}`,
          fields: { id: "string", o: "string" },
          actions: ["read", "update"],
          tenant: { field: "o", scope: "organization" },
        },
      ]),
    );
    const grants = Array.from({ length: 160 }, (_, index) => ({
      allow: `r${String(index % 80)}.${index < 80 ? "read" : "update"}`,
      to: ["owner", "member", "viewer"],
    }));
    const text = JSON.stringify({
      ...DEFAULT_PRESET.definition,
      resources,
      grants,
      rows: {},
    });
    expect(text.length).toBeLessThan(32_768);
    const started = performance.now();
    const result = await playgroundSql(text);
    const elapsed = performance.now() - started;
    expect(result.ok).toBe(true);
    expect(elapsed).toBeLessThan(5000);
  });
});
