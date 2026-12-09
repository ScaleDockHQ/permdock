import { definePermissions, resource } from "permdock";
import { z } from "zod";

export const CarePlan = z.object({
  id: z.string(),
  org_id: z.string(),
  restricted: z.boolean(),
});

export const permissions = definePermissions({
  care_plan: resource(CarePlan, {
    actions: ["read", "audit"],
    relations: { org: { field: "org_id", memberOf: "org" } },
    audit: { reads: "logged", purposes: ["treatment", "billing", "research"] },
  }),
});
