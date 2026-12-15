import { expect, it } from "vitest";

import type { QualifierSource } from "../../index.ts";

/**
 * A `QualifierSource` answers only values it was asked about, never invents
 * one, and keeps tenants apart: `known` lists values that exist for `resource`
 * in `tenant`, `unknown` one that does not, and `otherTenant` a tenant where
 * none of `known` exists.
 */
export function testQualifierSource(
  source: QualifierSource,
  options: {
    readonly resource: string;
    readonly tenant?: string;
    readonly known: readonly string[];
    readonly unknown?: string;
    readonly otherTenant?: string;
  },
): void {
  const unknown = options.unknown ?? "__permdock_unknown__";
  const tenant = options.tenant === undefined ? {} : { tenant: options.tenant };

  it("answers the known values it was asked about, and no others", async () => {
    const values = [...new Set([...options.known, unknown])].toSorted();
    const answer = await source.known({
      resource: options.resource,
      ...tenant,
      values,
    });
    expect(Array.isArray(answer)).toBe(true);
    expect(answer.every((value) => values.includes(value))).toBe(true);
    expect(new Set(answer)).toStrictEqual(new Set(options.known));
    expect(answer).not.toContain(unknown);
  });

  it("knows nothing of an undeclared resource or an empty question", async () => {
    expect(
      await source.known({
        resource: "__permdock_unknown__",
        ...tenant,
        values: [...options.known],
      }),
    ).toStrictEqual([]);
    expect(
      await source.known({ resource: options.resource, ...tenant, values: [] }),
    ).toStrictEqual([]);
  });

  if (options.otherTenant !== undefined) {
    const other = options.otherTenant;

    it("keeps one tenant's values from another", async () => {
      expect(
        await source.known({
          resource: options.resource,
          tenant: other,
          values: [...options.known],
        }),
      ).toStrictEqual([]);
    });
  }
}
