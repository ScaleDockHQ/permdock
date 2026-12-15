import { describe, expectTypeOf, it } from "vitest";
import { z } from "zod";

import type { AccessCheck, PermDock } from "../../src/index.ts";

import { definePermissions, resource } from "../../src/index.ts";

const permissions = definePermissions({
  quote: resource(z.object({ id: z.string(), total: z.number() }), {
    id: "id",
    actions: ["update"],
  }),
});

declare const permdock: PermDock;

describe("permdock.check", () => {
  it("types data as the permission's row", () => {
    expectTypeOf(
      permdock.check(permissions.quote.update, {
        tenant: "T",
        data: { id: "q1", total: 3 },
      }),
    ).toEqualTypeOf<AccessCheck>();
    // @ts-expect-error total is a number on the quote row
    permdock.check(permissions.quote.update, { data: { total: "3" } });
  });

  it("takes data of no known type, such as a request body", () => {
    const body: unknown = JSON.parse("{}");
    expectTypeOf(
      permdock.check(permissions.quote.update, { data: body }),
    ).toEqualTypeOf<AccessCheck>();
  });
});
