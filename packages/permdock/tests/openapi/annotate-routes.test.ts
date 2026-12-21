import { describe, expect, it } from "vitest";

import {
  routeHandlersFromSource,
  routePath,
  routesFromSource,
  stripRouteBase,
} from "../../src/cli/openapi/route-handlers.ts";
import {
  operationsEntriesModule,
  operationsModule,
} from "../../src/openapi/annotate-routes.ts";

describe("route annotation", () => {
  it("reads @permission, @permissionCheck and @oauthScopes", () => {
    const source = `/** @permission post.create
 * @permissionCheck handler
 * @oauthScopes posts:write,posts:read
 */
export async function POST() {
  return new Response();
}
`;
    const routes = routesFromSource("app/orgs/[org]/posts/route.ts", source);
    expect(routePath("app/orgs/[org]/posts/route.ts")).toBe(
      "/orgs/{org}/posts",
    );
    expect(routes).toStrictEqual([
      {
        method: "POST",
        path: "/orgs/{org}/posts",
        permission: "post.create",
        check: "handler",
        oauthScopes: ["posts:write", "posts:read"],
      },
    ]);
    expect(operationsModule(routes)).toContain(
      '"POST /orgs/{org}/posts": { permission: permissions.post.create, oauthScopes: ["posts:write", "posts:read"], enforcement: "handler" },',
    );
  });

  it("inventories unannotated handlers, isolates per-method declarations, strips a route base and reports syntax errors", () => {
    expect(stripRouteBase("/api/v1/posts", "/api")).toBe("/v1/posts");
    expect(stripRouteBase("/api", "/api")).toBe("/");
    expect(stripRouteBase("/api2/posts", "/api")).toBe("/api2/posts");

    const source = `export const GET = wrap(async () => new Response(), { authorization: "public" });
export const POST = wrap(async () => new Response(), { policy: "user" });
`;
    const scanned = routeHandlersFromSource(
      "apps/api/app/api/v1/webhooks/[id]/route.ts",
      source,
      { base: "/api" },
    );
    expect(scanned.ok).toBe(true);
    if (scanned.ok) {
      expect(
        scanned.handlers.map((item) => `${item.method} ${item.path}`),
      ).toStrictEqual(["GET /v1/webhooks/{id}", "POST /v1/webhooks/{id}"]);
      expect(scanned.handlers[0]?.declarationSource).toContain(
        'authorization: "public"',
      );
      expect(scanned.handlers[1]?.declarationSource).not.toContain(
        'authorization: "public"',
      );
    }

    const broken = routeHandlersFromSource(
      "app/api/v1/broken/route.ts",
      "export const GET = (",
    );
    expect(broken.ok).toBe(false);

    const reexported = routeHandlersFromSource(
      "app/api/v1/reexport/route.ts",
      [
        'const publicGet = wrap(async () => new Response(), { authorization: "public" });',
        "function postHandler() { return new Response(); }",
        "export { publicGet as GET, postHandler as POST };",
      ].join("\n"),
      { base: "/api" },
    );
    expect(reexported.ok).toBe(true);
    if (reexported.ok) {
      expect(reexported.handlers[0]?.declarationSource).toContain(
        'authorization: "public"',
      );
      expect(reexported.handlers[1]?.declarationSource).toContain(
        "function postHandler()",
      );
    }

    expect(
      routeHandlersFromSource(
        "lib/not-a-route.ts",
        "export const GET = () => {};",
      ),
    ).toStrictEqual({ ok: true, handlers: [] });
  });

  it("emits named typed OperationEntry records and omits permissions import when unused", () => {
    const withPerms = operationsEntriesModule(
      [
        {
          name: "tenantEntries",
          routes: [
            {
              method: "POST",
              path: "/v1/orgs/{orgId}/posts",
              permission: "post.create",
              operationId: "createPost",
              check: "handler",
              oauthScopes: ["posts:write"],
            },
          ],
        },
        {
          name: "scopeEntries",
          shape: "scope",
          routes: [
            { method: "GET", path: "/v1/admin/users" },
            { method: "DELETE", path: "/v1/admin/users/{id}" },
          ],
        },
      ],
      { permissionsImport: "../permdock/permissions.ts" },
    );
    expect(withPerms).toContain(
      'import type { OperationEntry } from "permdock/openapi";',
    );
    expect(withPerms).toContain(
      'import { permissions } from "../permdock/permissions.ts";',
    );
    expect(withPerms).toContain("export const tenantEntries = {");
    expect(withPerms).toContain('    enforcement: "handler",');
    expect(withPerms).toContain('    oauthScopes: ["posts:write"],');
    expect(withPerms).toContain('    operationId: "createPost",');
    expect(withPerms).toContain("    permission: permissions.post.create,");
    expect(withPerms).toContain("} satisfies Record<string, OperationEntry>;");
    expect(withPerms.indexOf("DELETE /v1/admin/users/{id}")).toBeLessThan(
      withPerms.indexOf("GET /v1/admin/users"),
    );

    const scopesOnly = operationsEntriesModule([
      {
        name: "scopeEntries",
        shape: "scope",
        routes: [{ method: "GET", path: "/v1/health" }],
      },
      { name: "emptyEntries", routes: [] },
      { name: "bareEntry", routes: [{ method: "POST", path: "/v1/ping" }] },
    ]);
    expect(scopesOnly).not.toContain("permissions");
    expect(scopesOnly).toContain(
      "export const emptyEntries = {} satisfies Record<string, OperationEntry>;",
    );
    expect(scopesOnly).toContain('  "POST /v1/ping": {},');
  });
});
