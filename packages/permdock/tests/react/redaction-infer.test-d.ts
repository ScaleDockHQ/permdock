import { describe, expectTypeOf, it } from "vitest";
import { z } from "zod";

import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { useRedaction } from "../../src/react/hooks.ts";

const typed = definePermissions({
  invoice: resource(z.object({ id: z.string(), amount: z.number() }), {
    id: "id",
    actions: ["read"],
  }),
  note: resource({ id: "id", actions: ["read"] }),
});

describe("useRedaction field names", () => {
  it("takes the field names of a schema row, whole or picked", () => {
    const whole = useRedaction(typed.invoice.read, { id: "i1", amount: 1 });
    const picked = useRedaction(typed.invoice.read, { id: "i1" });
    expectTypeOf(whole.visible).parameter(0).toEqualTypeOf<"id" | "amount">();
    expectTypeOf(picked.visible).parameter(0).toEqualTypeOf<"id" | "amount">();
  });

  it("takes the field names of the row for a resource without a schema", () => {
    const view = useRedaction(typed.note.read, { id: "n1", body: "x" });
    expectTypeOf(view.visible).parameter(0).toEqualTypeOf<"id" | "body">();
  });
});
