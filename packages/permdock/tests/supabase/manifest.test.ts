import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { PermDockValidationError } from "../../src/core/validation-error.ts";
import { parseSupabaseManifest } from "../../src/supabase/index.ts";
import { supabaseManifestSchema } from "../../src/supabase/manifest-schema.ts";
import { supabaseHookManifestFixture } from "../../src/testing/supabase-fixtures.ts";

const read = (path: string): unknown =>
  JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));

describe(parseSupabaseManifest, () => {
  it("shares its schema with schemas/supabase-manifest-v2.json", () => {
    expect(read("../../schemas/supabase-manifest-v2.json")).toStrictEqual(
      supabaseManifestSchema,
    );
  });

  it("reads the fixture and the committed example manifest", () => {
    expect(parseSupabaseManifest(supabaseHookManifestFixture)).toStrictEqual(
      supabaseHookManifestFixture,
    );
    const example = read(
      "../../../../apps/examples/next-better-supabase/permdock.manifest.json",
    );
    expect(parseSupabaseManifest(example)).toStrictEqual(example);
    expect(parseSupabaseManifest(JSON.stringify(example))).toStrictEqual(
      example,
    );
  });

  it("returns a frozen copy", () => {
    const manifest = parseSupabaseManifest(supabaseHookManifestFixture);
    expect(manifest).not.toBe(supabaseHookManifestFixture);
    expect(Object.isFrozen(manifest.rls.scopes)).toBe(true);
  });

  it("reads the interactive-only helper that rls generate writes", () => {
    const manifest = parseSupabaseManifest({
      ...supabaseHookManifestFixture,
      rls: {
        ...supabaseHookManifestFixture.rls,
        helpers: [
          ...supabaseHookManifestFixture.rls.helpers,
          {
            name: "permdock_interactive_allows",
            args: "p_grant text",
            returns: "boolean",
            execute: ["authenticated"],
          },
        ],
      },
    });
    expect(manifest.rls.helpers.at(-1)?.name).toBe(
      "permdock_interactive_allows",
    );
  });

  it("refuses another major, a missing field and an unknown property", () => {
    const cases: readonly [unknown, RegExp][] = [
      [
        { ...supabaseHookManifestFixture, version: 3 },
        /at version: Expected 2/u,
      ],
      [
        { ...supabaseHookManifestFixture, markers: undefined },
        /at markers: Required/u,
      ],
      [
        {
          ...supabaseHookManifestFixture,
          rls: {
            ...supabaseHookManifestFixture.rls,
            suspension: { owners: {} },
          },
        },
        /at rls\.suspension\.owners: Unexpected property/u,
      ],
      ["{", /Expected JSON text/u],
    ];
    for (const [input, message] of cases) {
      const json =
        typeof input === "string" ? input : JSON.parse(JSON.stringify(input));
      expect(() => parseSupabaseManifest(json)).toThrow(message);
    }
    expect(() =>
      parseSupabaseManifest({ ...supabaseHookManifestFixture, version: 3 }),
    ).toThrow(PermDockValidationError);
  });

  it("refuses a v1 manifest", () => {
    const {
      names: _names,
      fixtureRoles: _fixtureRoles,
      ...v1
    } = supabaseHookManifestFixture;
    const manifest = {
      ...v1,
      $schema: "https://permdock.com/schemas/supabase-manifest-v1.json",
      version: 1,
    };
    expect(() => parseSupabaseManifest(manifest)).toThrow(
      PermDockValidationError,
    );
    expect(() => parseSupabaseManifest(manifest)).toThrow(
      "PermDock: invalid Supabase manifest at version: Expected 2, got 1: run permdock supabase inspect --out to write a v2 manifest",
    );
  });

  it("refuses a manifest without a field v2 requires", () => {
    const { rls } = supabaseHookManifestFixture;
    const cases: readonly [unknown, RegExp][] = [
      [{ ...supabaseHookManifestFixture, names: undefined }, /at names/u],
      [
        { ...supabaseHookManifestFixture, fixtureRoles: undefined },
        /at fixtureRoles/u,
      ],
      [
        {
          ...supabaseHookManifestFixture,
          hook: { ...supabaseHookManifestFixture.hook, activeFrom: undefined },
        },
        /at hook\.activeFrom/u,
      ],
      [
        {
          ...supabaseHookManifestFixture,
          rls: { ...rls, tableReads: undefined },
        },
        /at rls\.tableReads/u,
      ],
      [
        {
          ...supabaseHookManifestFixture,
          rls: {
            ...rls,
            tenantPureHelpers: rls.tenantPureHelpers.map(
              ({ keyPosition: _keyPosition, ...helper }) => helper,
            ),
          },
        },
        /at rls\.tenantPureHelpers\.0\.keyPosition/u,
      ],
    ];
    for (const [input, message] of cases) {
      expect(() =>
        parseSupabaseManifest(JSON.parse(JSON.stringify(input))),
      ).toThrow(message);
    }
  });

  it("checks minItems and uniqueItems", () => {
    expect(() =>
      parseSupabaseManifest({
        ...supabaseHookManifestFixture,
        requires: {
          matrix: "capability-matrix-v1.0.0",
          capabilities: ["auth.session.get_claims", "auth.session.get_claims"],
        },
      }),
    ).toThrow(/Expected unique items/u);
    const [membership] = supabaseHookManifestFixture.memberships;
    expect(() =>
      parseSupabaseManifest({
        ...supabaseHookManifestFixture,
        memberships: [{ ...membership, role: [{ column: "role" }] }],
      }),
    ).toThrow(/at memberships\.0\.role: Expected exactly one matching form/u);
  });
});
