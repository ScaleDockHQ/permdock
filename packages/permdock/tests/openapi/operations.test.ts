import { describe, expect, it } from "vitest";

import type { OperationSkipCause } from "../../src/openapi/index.ts";

import {
  operationCoverage,
  operationPermissions,
  operationPermissionsFromOpenApi,
} from "../../src/openapi/index.ts";
import { permissions } from "../fixtures/quick-start.ts";

describe(operationPermissions, () => {
  const operations = operationPermissions(
    {
      "GET /posts": permissions.post.list,
      "POST /posts": {
        permission: permissions.post.create,
        operationId: "create_post",
      },
      "GET /posts/{id}": {
        permission: permissions.post.read,
        operationId: "get_post",
      },
      "GET /posts/drafts": permissions.post.update,
      "delete /posts/{id}": permissions.post.delete,
    },
    { base: "/api/v1" },
  );

  it("matches a request by method and template, a literal segment first", () => {
    expect(operations.forRequest("get", "/api/v1/posts")?.key).toBe(
      "post.list",
    );
    expect(operations.forRequest("GET", "/api/v1/posts/p1?x=1")?.key).toBe(
      "post.read",
    );
    expect(operations.forRequest("GET", "/api/v1/posts/drafts/")?.key).toBe(
      "post.update",
    );
    expect(operations.forRequest("DELETE", "/api/v1/posts/p1")?.key).toBe(
      "post.delete",
    );
    expect(operations.forRequest("PATCH", "/api/v1/posts/p1")).toBeUndefined();
    expect(operations.forRequest("GET", "/other/posts")).toBeUndefined();
    expect(
      operations.forRequest("GET", "/api/v1/posts/p1/comments"),
    ).toBeUndefined();
  });

  it("matches a HEAD request to the GET entry of its path when no HEAD entry matches", () => {
    expect(operations.forRequest("HEAD", "/api/v1/posts/p1")?.key).toBe(
      "post.read",
    );
    expect(operations.forRequest("head", "/api/v1/posts")?.key).toBe(
      "post.list",
    );
    expect(operations.forRequest("HEAD", "/api/v1/nope")).toBeUndefined();
    const withHead = operationPermissions({
      "GET /posts/{id}": permissions.post.read,
      "HEAD /posts/{id}": permissions.post.list,
      "GET /drafts": { oauthScopes: ["api:read"] },
    });
    expect(withHead.forRequest("HEAD", "/posts/p1")?.key).toBe("post.list");
    expect(withHead.forRequest("HEAD", "/drafts")).toBeUndefined();
    expect(withHead.oauthScopesForRequest("HEAD", "/drafts")).toStrictEqual([
      "api:read",
    ]);
    expect(operations.forRequest("POST", "/api/v1/posts/p1")).toBeUndefined();
  });

  it("answers an operation id, as a tool name", () => {
    expect(operations.forOperation("get_post")?.key).toBe("post.read");
    expect(operations.forOperation("create_post")?.key).toBe("post.create");
    expect(operations.forOperation("nope")).toBeUndefined();
  });

  it("answers the OAuth scopes an operation declares, by request or operation id", () => {
    const scoped = operationPermissions(
      {
        "GET /exports/{id}": {
          permission: permissions.post.read,
          operationId: "get_export",
          oauthScopes: ["api:read"],
        },
        "POST /exports": {
          permission: permissions.post.read,
          operationId: "create_export",
          oauthScopes: ["api:write"],
        },
        "GET /posts": permissions.post.list,
      },
      { base: "/api" },
    );
    expect(
      scoped.oauthScopesForRequest("GET", "/api/exports/e1"),
    ).toStrictEqual(["api:read"]);
    expect(scoped.oauthScopesForRequest("POST", "/api/exports")).toStrictEqual([
      "api:write",
    ]);
    expect(scoped.oauthScopesForRequest("GET", "/api/posts")).toBeUndefined();
    expect(scoped.oauthScopesForRequest("GET", "/nope")).toBeUndefined();
    expect(scoped.oauthScopesForOperation("create_export")).toStrictEqual([
      "api:write",
    ]);
    expect(scoped.oauthScopesForOperation("nope")).toBeUndefined();
    expect(() =>
      operationPermissions({
        "GET /posts": { permission: permissions.post.list, oauthScopes: [] },
      }),
    ).toThrow(/oauthScopes/u);
  });

  it("gives each operation the OAuth scopes of its method unless it sets its own", () => {
    const scoped = operationPermissions(
      {
        "GET /posts": permissions.post.list,
        "HEAD /posts/{id}": permissions.post.read,
        "POST /posts": permissions.post.create,
        "DELETE /posts/{id}": {
          permission: permissions.post.delete,
          operationId: "delete_post",
          oauthScopes: ["api:admin"],
        },
        "PUT /posts/{id}": permissions.post.update,
      },
      {
        base: "/api",
        oauthScopes: {
          get: ["api:read"],
          POST: ["api:write"],
          DELETE: ["api:write"],
        },
      },
    );
    expect(scoped.oauthScopesForRequest("GET", "/api/posts")).toStrictEqual([
      "api:read",
    ]);
    expect(scoped.oauthScopesForRequest("HEAD", "/api/posts/p1")).toStrictEqual(
      ["api:read"],
    );
    expect(scoped.oauthScopesForRequest("POST", "/api/posts")).toStrictEqual([
      "api:write",
    ]);
    expect(scoped.oauthScopesForOperation("delete_post")).toStrictEqual([
      "api:admin",
    ]);
    expect(
      scoped.oauthScopesForRequest("PUT", "/api/posts/p1"),
    ).toBeUndefined();
    expect(
      scoped.entries().find((entry) => entry.method === "POST")?.oauthScopes,
    ).toStrictEqual(["api:write"]);
    expect(() =>
      operationPermissions(
        { "GET /posts": permissions.post.list },
        { oauthScopes: { FETCH: ["api:read"] } },
      ),
    ).toThrow(/FETCH/u);
    expect(() =>
      operationPermissions(
        { "GET /posts": permissions.post.list },
        { oauthScopes: { GET: [] } },
      ),
    ).toThrow(/oauthScopes/u);
  });

  it("gives a route without a permission its method's OAuth scopes when it lists none", () => {
    const byMethod = {
      GET: ["api:read"],
      POST: ["api:write"],
      PUT: ["api:write"],
      PATCH: ["api:write"],
      DELETE: ["api:write"],
    };
    const scoped = operationPermissions(
      {
        "GET /threads": {},
        "POST /threads": { operationId: "create_thread" },
        "DELETE /threads/{id}": { enforcement: "handler" },
        "GET /me/api-keys": { oauthScopes: ["apiKey:own"] },
        "GET /me/slack/start": { oauthScopes: ["api:write"] },
        "GET /posts": permissions.post.list,
      },
      { base: "/api", oauthScopes: byMethod },
    );
    expect(scoped.oauthScopesForRequest("GET", "/api/threads")).toStrictEqual([
      "api:read",
    ]);
    expect(scoped.oauthScopesForRequest("HEAD", "/api/threads")).toStrictEqual([
      "api:read",
    ]);
    expect(scoped.oauthScopesForOperation("create_thread")).toStrictEqual([
      "api:write",
    ]);
    expect(
      scoped.handler.oauthScopesForRequest("DELETE", "/api/threads/t1"),
    ).toStrictEqual(["api:write"]);
    expect(
      scoped.oauthScopesForRequest("GET", "/api/me/api-keys"),
    ).toStrictEqual(["apiKey:own"]);
    expect(
      scoped.oauthScopesForRequest("GET", "/api/me/slack/start"),
    ).toStrictEqual(["api:write"]);
    expect(scoped.forRequest("GET", "/api/threads")).toBeUndefined();
    expect(scoped.forRequest("GET", "/api/posts")).toBe(permissions.post.list);
    expect(
      scoped
        .entries()
        .map(({ method, path, oauthScopes }) => ({
          method,
          path,
          oauthScopes,
        })),
    ).toStrictEqual([
      { method: "GET", path: "/threads", oauthScopes: ["api:read"] },
      { method: "POST", path: "/threads", oauthScopes: ["api:write"] },
      { method: "DELETE", path: "/threads/{id}", oauthScopes: ["api:write"] },
      { method: "GET", path: "/me/api-keys", oauthScopes: ["apiKey:own"] },
      { method: "GET", path: "/me/slack/start", oauthScopes: ["api:write"] },
      { method: "GET", path: "/posts", oauthScopes: ["api:read"] },
    ]);
    expect(() =>
      operationPermissions(
        { "OPTIONS /threads": {} },
        { oauthScopes: { GET: ["api:read"] } },
      ),
    ).toThrow(
      "PermDock: operation 'OPTIONS /threads' sets no permission and no oauthScopes, and the oauthScopes option sets none for OPTIONS",
    );
    expect(() => operationPermissions({ "GET /threads": {} })).toThrow(
      "needs a permission, oauthScopes or both",
    );
  });

  it("declares OAuth scopes for an operation without a permission", () => {
    const scoped = operationPermissions({
      "POST /chat": { oauthScopes: ["api:chat"], operationId: "chat" },
    });
    expect(scoped.forRequest("POST", "/chat")).toBeUndefined();
    expect(scoped.forOperation("chat")).toBeUndefined();
    expect(scoped.oauthScopesForRequest("POST", "/chat")).toStrictEqual([
      "api:chat",
    ]);
    expect(scoped.oauthScopesForOperation("chat")).toStrictEqual(["api:chat"]);
    expect(() =>
      operationPermissions({ "POST /chat": { operationId: "chat" } }),
    ).toThrow("needs a permission, oauthScopes or both");
    expect(() =>
      operationPermissions({
        // SAFETY: an untyped caller passing a key where a permission belongs.
        "POST /chat": { permission: "chat" as never, oauthScopes: ["x"] },
      }),
    ).toThrow("needs a permission, oauthScopes or both");
  });

  it("refuses a key that is not a method and a path", () => {
    expect(() =>
      operationPermissions({ "/posts": permissions.post.list }),
    ).toThrow("must be a method and a path");
    expect(() =>
      operationPermissions({ "FETCH /posts": permissions.post.list }),
    ).toThrow("must be a method and a path");
  });

  it("reads x-permdock-permissions from an OpenAPI document", () => {
    const fromDocument = operationPermissionsFromOpenApi(
      {
        paths: {
          "/posts/{id}": {
            parameters: [],
            get: {
              operationId: "get_post",
              "x-permdock-permissions": ["post.read"],
            },
            delete: { "x-permdock-permissions": ["post.delete"] },
            put: { "x-permdock-permissions": ["post.update", "post.publish"] },
            patch: { "x-permdock-permissions": ["nope.read"] },
          },
          "/broken": "x",
        },
      },
      permissions,
    );
    expect(fromDocument.forOperation("get_post")?.key).toBe("post.read");
    expect(fromDocument.forRequest("DELETE", "/posts/p1")?.key).toBe(
      "post.delete",
    );
    expect(fromDocument.forRequest("PUT", "/posts/p1")).toBeUndefined();
    expect(fromDocument.forRequest("PATCH", "/posts/p1")).toBeUndefined();
    expect(
      operationPermissionsFromOpenApi(null, permissions).forOperation("x"),
    ).toBeUndefined();
  });
});

describe("operationPermissionsFromOpenApi security and enforcement", () => {
  const document = {
    components: {
      securitySchemes: {
        oauth: { type: "oauth2", flows: {} },
        key: { type: "apiKey", in: "header", name: "x-key" },
      },
    },
    security: [{ oauth: ["customers:read"], key: ["ignored"] }],
    paths: {
      "/customers": {
        get: { operationId: "list_customers" },
        post: {
          security: [{ oauth: ["customers:write", "customers:read"] }],
          "x-permdock-permissions": ["post.create"],
        },
      },
      "/health": { get: { security: [] } },
      "/legacy": {
        get: {
          "x-permdock-permissions": ["post.read"],
          "x-permdock-enforcement": "handler",
        },
      },
      "/odd": {
        get: {
          "x-permdock-permissions": ["post.read"],
          "x-permdock-enforcement": "both",
        },
      },
    },
  };
  const skipped: [string, OperationSkipCause][] = [];
  const operations = operationPermissionsFromOpenApi(document, permissions, {
    onSkip: (operation, cause) => {
      skipped.push([`${operation.method} ${operation.path}`, cause]);
    },
  });

  it("builds a scope-only entry from the document-level OAuth requirement", () => {
    expect(operations.forRequest("GET", "/customers")).toBeUndefined();
    expect(operations.oauthScopesForRequest("GET", "/customers")).toStrictEqual(
      ["customers:read"],
    );
    expect(operations.oauthScopesForOperation("list_customers")).toStrictEqual([
      "customers:read",
    ]);
  });

  it("prefers the operation-level requirement and keeps the permission", () => {
    expect(operations.forRequest("POST", "/customers")?.key).toBe(
      "post.create",
    );
    expect(
      operations.oauthScopesForRequest("POST", "/customers"),
    ).toStrictEqual(["customers:write", "customers:read"]);
  });

  it("skips security: [] as public and an invalid enforcement as an invalid extension", () => {
    expect(skipped).toStrictEqual([
      ["GET /health", "public"],
      ["GET /odd", "invalid-extension"],
    ]);
  });

  it("splits kernel-enforced from handler-enforced operations", () => {
    expect(
      operations.kernel.entries().map((entry) => entry.path),
    ).toStrictEqual(["/customers", "/customers"]);
    expect(
      operations.handler.entries().map((entry) => entry.path),
    ).toStrictEqual(["/legacy"]);
    expect(operations.handler.forRequest("GET", "/legacy")?.key).toBe(
      "post.read",
    );
    expect(operations.kernel.forRequest("GET", "/legacy")).toBeUndefined();
    expect(operations.entries()).toHaveLength(3);
  });

  it("matches a hand-written operationPermissions over a 63-operation document", () => {
    const paths = Object.fromEntries(
      Array.from({ length: 63 }, (_, index) => [
        `/r${index}`,
        { get: { security: [{ oauth: [`r${index}:read`] }] } },
      ]),
    );
    const read = operationPermissionsFromOpenApi(
      { components: document.components, paths },
      permissions,
    );
    const written = operationPermissions(
      Object.fromEntries(
        Array.from({ length: 63 }, (_, index) => [
          `GET /r${index}`,
          { oauthScopes: [`r${index}:read`] },
        ]),
      ),
    );
    expect(read.entries()).toStrictEqual(written.entries());
  });

  it("rejects an enforcement value on a hand-written entry", () => {
    expect(() =>
      operationPermissions({
        "GET /x": {
          permission: permissions.post.read,
          // SAFETY: proves the runtime check for a value the type forbids.
          enforcement: "both" as never,
        },
      }),
    ).toThrow("must be 'kernel' or 'handler'");
  });
});

describe("x-permdock-enforcement and x-permdock-oauthScopes", () => {
  it("reads a permission, a check and scopes from the extensions", () => {
    const operations = operationPermissionsFromOpenApi(
      {
        paths: {
          "/posts": {
            post: {
              "x-permdock-permissions": ["post.create"],
              "x-permdock-enforcement": "handler",
              "x-permdock-oauthScopes": ["posts:write"],
            },
          },
        },
      },
      permissions,
    );
    expect(operations.forRequest("POST", "/posts")).toBe(
      permissions.post.create,
    );
    expect(operations.entries()[0]?.enforcement).toBe("handler");
    expect(operations.oauthScopesForRequest("POST", "/posts")).toStrictEqual([
      "posts:write",
    ]);
  });

  it("reads x-permdock-enforcement: handler with no key as a handler check, scope-only when scopes are declared", () => {
    const skipped: OperationSkipCause[] = [];
    const operations = operationPermissionsFromOpenApi(
      {
        paths: {
          "/posts": {
            get: { "x-permdock-enforcement": "handler" },
            post: {
              "x-permdock-enforcement": "handler",
              "x-permdock-oauthScopes": ["posts:write"],
            },
          },
        },
      },
      permissions,
      {
        onSkip: (_operation, cause) => {
          skipped.push(cause);
        },
      },
    );
    expect(skipped).toStrictEqual(["handler"]);
    expect(operations.entries()).toHaveLength(1);
    expect(operations.entries()[0]?.enforcement).toBe("handler");
    expect(operations.oauthScopesForRequest("POST", "/posts")).toStrictEqual([
      "posts:write",
    ]);
  });

  it("leaves out an operation that still carries the removed x-oauth-scopes", () => {
    const skipped: OperationSkipCause[] = [];
    const operations = operationPermissionsFromOpenApi(
      {
        paths: {
          "/posts": {
            get: {
              "x-permdock-permissions": ["post.read"],
              "x-oauth-scopes": ["posts:read"],
            },
          },
        },
      },
      permissions,
      {
        onSkip: (_operation, cause) => {
          skipped.push(cause);
        },
      },
    );
    expect(skipped).toStrictEqual(["invalid-extension"]);
    expect(operations.entries()).toStrictEqual([]);
  });

  it("leaves out an operation that still carries the removed x-authorization", () => {
    const skipped: OperationSkipCause[] = [];
    const operations = operationPermissionsFromOpenApi(
      {
        paths: {
          "/posts": {
            get: { "x-authorization": "post.read" },
            post: {
              "x-permdock-permissions": ["post.create"],
              "x-authorization": "post.create",
            },
          },
        },
      },
      permissions,
      {
        onSkip: (_operation, cause) => {
          skipped.push(cause);
        },
      },
    );
    expect(skipped).toStrictEqual(["invalid-extension", "invalid-extension"]);
    expect(operations.entries()).toStrictEqual([]);
    expect(operations.forRequest("GET", "/posts")).toBeUndefined();
  });

  it("skips an x-permdock-oauthScopes value that is not a list of strings", () => {
    const skipped: OperationSkipCause[] = [];
    operationPermissionsFromOpenApi(
      {
        paths: {
          "/posts": { get: { "x-permdock-oauthScopes": "posts:read" } },
        },
      },
      permissions,
      {
        onSkip: (_operation, cause) => {
          skipped.push(cause);
        },
      },
    );
    expect(skipped).toStrictEqual(["invalid-extension"]);
  });
});

describe("operation coverage", () => {
  const document = {
    paths: {
      "/api/orgs/{orgId}/posts": {
        get: { "x-permdock-permissions": ["post.list"] },
        post: {},
      },
      "/api/orgs/{orgId}/posts/{postId}": { get: {}, delete: {} },
      "/api/health": { get: {} },
    },
  };
  const operations = operationPermissions({
    "GET /orgs/{org}/posts": permissions.post.list,
    "GET /orgs/{org}/posts/{id}": permissions.post.read,
    "GET /orgs/{org}/gone": permissions.post.read,
  });

  it("lists the declared operations in order", () => {
    expect(
      operations.entries().map((entry) => `${entry.method} ${entry.path}`),
    ).toStrictEqual([
      "GET /orgs/{org}/posts",
      "GET /orgs/{org}/posts/{id}",
      "GET /orgs/{org}/gone",
    ]);
    expect(operations.entries()[0]?.permission?.key).toBe("post.list");
  });

  it("reports tenant-path operations without an entry and entries without an operation", () => {
    expect(
      operationCoverage(operations, document, {
        tenantPaths: ["/orgs/{id}"],
        base: "/api",
      }),
    ).toStrictEqual({
      undeclared: [
        "POST /api/orgs/{orgId}/posts",
        "DELETE /api/orgs/{orgId}/posts/{postId}",
      ],
      stale: ["GET /orgs/{org}/gone"],
    });
  });

  it("ignores operations outside the tenant paths", () => {
    expect(
      operationCoverage(operations, document, {
        tenantPaths: ["/teams"],
        base: "/api",
      }).undeclared,
    ).toStrictEqual([]);
  });

  it("tells onSkip why each operation was left out", () => {
    const skipped: string[] = [];
    operationPermissionsFromOpenApi(
      {
        paths: {
          "/a": {
            get: {},
            post: { "x-permdock-permissions": ["post.read", "post.list"] },
            put: { "x-permdock-permissions": ["nope.read"] },
            patch: { "x-permdock-permissions": "post.read" },
            delete: { operationId: "del", "x-permdock-permissions": [] },
          },
        },
      },
      permissions,
      {
        onSkip: (operation, cause: OperationSkipCause) => {
          skipped.push(
            `${operation.method} ${operation.path} ${operation.operationId ?? "-"} ${cause}`,
          );
        },
      },
    );
    expect(skipped).toStrictEqual([
      "GET /a - no-permission",
      "POST /a - several-permissions",
      "PUT /a - unknown-permission",
      "PATCH /a - invalid-extension",
      "DELETE /a del no-permission",
    ]);
  });

  it("matches routes through the segment trie with literal priority, declaration order and HEAD fallback", () => {
    const many: Record<
      string,
      typeof permissions.post.read | typeof permissions.post.list
    > = {};
    for (let i = 0; i < 120; i += 1) {
      many[`GET /v1/orgs/{orgId}/items-${String(i)}/{itemId}`] =
        permissions.post.read;
    }
    many["GET /v1/orgs/{orgId}/items-0/special"] = permissions.post.list;
    many["GET /v1/orgs/{first}/shared/{second}"] = permissions.post.read;
    many["GET /v1/orgs/{a}/shared/{b}"] = permissions.post.list;

    const indexed = operationPermissions(many);
    expect(indexed.forRequest("GET", "/v1/orgs/o1/items-0/special")?.key).toBe(
      "post.list",
    );
    expect(indexed.forRequest("GET", "/v1/orgs/o1/items-99/row-1")?.key).toBe(
      "post.read",
    );
    expect(indexed.forRequest("HEAD", "/v1/orgs/o1/items-99/row-1")?.key).toBe(
      "post.read",
    );
    expect(indexed.forRequest("GET", "/v1/orgs/o1/shared/s1")?.key).toBe(
      "post.read",
    );
    expect(
      indexed.forRequest("POST", "/v1/orgs/o1/items-99/row-1"),
    ).toBeUndefined();
  });
});
