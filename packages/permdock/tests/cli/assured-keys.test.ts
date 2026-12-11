import { describe, expect, it } from "vitest";

import { assuredKeysOf } from "../../src/cli/sql/assured-keys.ts";

const entry = (
  permission: string,
  assurance?: readonly { kind: "assurance"; maxAge?: number }[],
) => ({
  item: {
    ...(assurance === undefined ? {} : { assurance }),
    grant: { permission: { key: permission }, effect: "allow" as const },
  },
});

const recent = (maxAge: number) => [{ kind: "assurance" as const, maxAge }];

describe(assuredKeysOf, () => {
  it("checks a key whose grants share one requirement, without warnings", () => {
    const warnings: string[] = [];
    const keys = new Map([
      [entry("org.transfer", recent(600)), "org.transfer"],
      [entry("org.transfer", recent(600)), "org.transfer"],
    ]);
    expect(
      assuredKeysOf("supabase", keys, new Set(["org.transfer"]), warnings),
    ).toStrictEqual(new Map([["org.transfer", { maxAge: 600 }]]));
    expect(warnings).toStrictEqual([]);
  });

  it("warns and refuses a key that shares its grant with an unconditional grant", () => {
    const warnings: string[] = [];
    const keys = new Map([
      [entry("org.transfer", recent(600)), "org.transfer"],
      [entry("org.transfer"), "org.transfer"],
    ]);
    expect(
      assuredKeysOf("supabase", keys, new Set(["org.transfer"]), warnings),
    ).toStrictEqual(new Map());
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("org.transfer");
  });

  it("warns when grant keys of one permission ask for different assurance", () => {
    const warnings: string[] = [];
    const keys = new Map([
      [entry("org.delete", recent(600)), "org.delete"],
      [entry("org.delete", recent(60)), "org.delete:admin"],
    ]);
    expect(
      assuredKeysOf(
        "supabase",
        keys,
        new Set(["org.delete", "org.delete:admin"]),
        warnings,
      ).size,
    ).toBe(2);
    expect(warnings).toStrictEqual([
      expect.stringContaining("different sign-in assurance"),
    ]);
  });

  it("checks nothing outside the supabase dialect", () => {
    const warnings: string[] = [];
    const keys = new Map([
      [entry("org.transfer", recent(600)), "org.transfer"],
    ]);
    expect(
      assuredKeysOf("postgres", keys, new Set(["org.transfer"]), warnings).size,
    ).toBe(0);
  });
});
