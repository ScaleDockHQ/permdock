import { crud, definePermissions, resource } from "permdock";
import { z } from "zod";

/** A row of `public.projects`. Field names are the column names RLS compiles to. */
export const Project = z.object({
  id: z.string(),
  organization_id: z.string(),
  name: z.string(),
});

export const permissions = definePermissions({
  project: resource(
    Project,
    crud({
      id: "id",
      relations: {
        organization: { field: "organization_id", memberOf: "organization" },
      },
    }),
  ),
});
