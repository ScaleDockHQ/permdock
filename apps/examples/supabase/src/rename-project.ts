import { withSupabase } from "@supabase/server";

import type { Database } from "./database.types.ts";
import type { JsonWebKeySet } from "./jwks.ts";
import type { AppPermDock, SupabaseEnv } from "./permdock.ts";

import { Project, permissions } from "./permissions.ts";

/**
 * `PATCH { id, name }`: renames a project. `@supabase/server` verifies the
 * caller's token; PermDock decides from the same claims, and the update runs as
 * the caller, so RLS decides again in the database.
 */
export function renameProject(
  env: SupabaseEnv & { readonly jwks: JsonWebKeySet },
  app: AppPermDock,
): (request: Request) => Promise<Response> {
  return withSupabase<Database>(
    {
      auth: "user",
      env: {
        url: env.url,
        publishableKeys: { default: env.publishableKey },
        secretKeys: { default: env.secretKey },
        jwks: env.jwks,
      },
    },
    async (request, ctx) => {
      const body: unknown = await request.json();
      const input = Project.pick({ id: true, name: true }).parse(body);
      const { data, error } = await ctx.supabase
        .from("projects")
        .select("id, organization_id, name")
        .eq("id", input.id)
        .maybeSingle();
      if (error !== null) {
        return Response.json(
          { ok: false, error: error.message },
          { status: 500 },
        );
      }
      if (data === null) {
        return Response.json({ ok: false }, { status: 404 });
      }
      const permdock = await app.fromClaims(ctx.jwtClaims);
      if (!permdock.can(permissions.project.update, Project.parse(data))) {
        return Response.json({ ok: false }, { status: 403 });
      }
      const updated = await ctx.supabase
        .from("projects")
        .update({ name: input.name })
        .eq("id", input.id)
        .select("id");
      return Response.json({
        ok: updated.error === null,
        rows: updated.data?.length ?? 0,
      });
    },
  );
}
