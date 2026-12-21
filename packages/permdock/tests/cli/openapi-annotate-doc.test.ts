import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

import { run } from "../../src/cli/core/run.ts";
import { jsonData, jsonError } from "./envelope.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const TMP = join(HERE, "../../tmp");
const temps: string[] = [];

const OPERATIONS = {
  "/orgs/{orgId}/posts": {
    get: {
      operationId: "listPosts",
      tags: ["posts"],
      "x-permdock-permissions": ["post.list"],
    },
    post: {
      operationId: "createPost",
      tags: ["posts"],
      "x-permdock-permissions": ["post.create"],
    },
  },
  "/orgs/{orgId}/posts/{id}": {
    delete: {
      operationId: "deletePost",
      tags: ["posts"],
      "x-permdock-permissions": ["post.delete"],
      "x-permdock-enforcement": "handler",
    },
  },
  "/health": { get: { operationId: "health", security: [] } },
  "/me": {
    get: { operationId: "me", "x-permdock-permissions": ["post.read"] },
  },
};

function workdir(paths: Record<string, unknown> = OPERATIONS): string {
  mkdirSync(TMP, { recursive: true });
  const dir = mkdtempSync(join(TMP, "annotate-doc-"));
  temps.push(dir);
  cpSync(
    join(HERE, "fixtures/mini-app/src/permissions.ts"),
    join(dir, "permissions.ts"),
  );
  writeFileSync(
    join(dir, "openapi.json"),
    JSON.stringify({
      openapi: "3.2.0",
      info: { title: "t", version: "1" },
      paths,
    }),
  );
  return dir;
}

function annotate(dir: string, ...flags: string[]) {
  return run(
    [
      "openapi",
      "annotate",
      "--doc",
      "openapi.json",
      "--permissions",
      "permissions.ts",
      "--out",
      "operations.ts",
      ...flags,
    ],
    { cwd: dir },
  );
}

describe("openapi annotate --doc", () => {
  afterEach(() => {
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("writes the map with operationIds, groups and tenant parameters", async () => {
    const dir = workdir();
    const result = await annotate(dir, "--tenant-path", "orgId");
    expect(result.code).toBe(0);
    const text = readFileSync(join(dir, "operations.ts"), "utf8");
    expect(text).toContain(
      '"GET /orgs/{orgId}/posts": { operationId: "listPosts", permission: permissions.post.list }',
    );
    expect(text).toContain('enforcement: "handler"');
    expect(text).not.toContain("/health");
    expect(text).toContain('"posts": [');
    expect(text).toContain('"POST /orgs/{orgId}/posts": "orgId"');
    expect(text).not.toContain('"GET /me": "orgId"');
    expect(result.stdout).toContain("warning  operation-no-tenant");
  });

  it("groups by first tag, then first path segment", async () => {
    const dir = workdir();
    const result = await run(
      [
        "openapi",
        "annotate",
        "--doc",
        "openapi.json",
        "--permissions",
        "permissions.ts",
        "--out",
        "operations.ts",
        "--json",
      ],
      { cwd: dir },
    );
    const data = jsonData(result.stdout);
    expect(data.groups).toStrictEqual({
      me: ["GET /me"],
      posts: [
        "GET /orgs/{orgId}/posts",
        "POST /orgs/{orgId}/posts",
        "DELETE /orgs/{orgId}/posts/{id}",
      ],
    });
    expect(data.skipped).toStrictEqual(["GET /health"]);
  });

  it("refuses unknown keys, duplicates ids and writes nothing", async () => {
    const dir = workdir({
      "/a": {
        get: { operationId: "same", "x-permdock-permissions": ["post.nope"] },
      },
      "/b": {
        get: { operationId: "same", "x-permdock-permissions": ["post.read"] },
        post: { operationId: "other" },
      },
    });
    const result = await annotate(dir);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain("operation-unknown-permission");
    expect(result.stdout).toContain("'post.nope'");
    expect(result.stdout).toContain("operation-id-duplicate");
    expect(result.stdout).toContain("operation-no-permission");
    expect(() => readFileSync(join(dir, "operations.ts"))).toThrow("ENOENT");
  });

  it("warns on a missing operationId and leaves the file with --check", async () => {
    const dir = workdir({
      "/p": { get: { "x-permdock-permissions": ["post.list"] } },
    });
    const stale = await annotate(dir, "--check");
    expect(stale.code).toBe(1);
    expect((await annotate(dir, "--dry-run")).stdout).toContain(
      "would write operations.ts",
    );
    expect(() => readFileSync(join(dir, "operations.ts"))).toThrow("ENOENT");
    const written = await annotate(dir);
    expect(written.code).toBe(0);
    expect(written.stdout).toContain("operation-id-missing");
    expect((await annotate(dir, "--check")).code).toBe(0);
  });

  it("reports usage errors as problems", async () => {
    const dir = workdir();
    const both = await run(
      ["openapi", "annotate", "--doc", "a", "--routes", "b", "--json"],
      { cwd: dir },
    );
    expect(both.code).toBe(2);
    const tenant = await annotate(dir, "--tenant-path", "a/b", "--json");
    expect(tenant.code).toBe(2);
    expect(jsonError(tenant.stderr)).toMatchObject({ reason: "invalid_value" });
    const none = await run(
      ["openapi", "annotate", "--doc", "openapi.json", "--json"],
      { cwd: dir },
    );
    expect(none.code).toBe(2);
    expect(jsonError(none.stderr)).toMatchObject({ reason: "input_required" });
  });

  it("groups by path segment or root, skips non-operations and reads a missing or invalid document", async () => {
    const dir = workdir({
      "/widgets/{id}": {
        parameters: [],
        get: {
          operationId: "getWidget",
          "x-permdock-permissions": ["post.read"],
        },
        trace: { "x-permdock-permissions": ["post.read"] },
      },
      "/{only}": {
        get: { operationId: "only", "x-permdock-permissions": ["post.read"] },
      },
      "/ignored": "not an object",
    });
    const result = await annotate(dir);
    expect(result.code).toBe(0);
    const text = readFileSync(join(dir, "operations.ts"), "utf8");
    expect(text).toContain('"widgets": [');
    expect(text).toContain('"root": [');
    const missing = await run(
      [
        "openapi",
        "annotate",
        "--doc",
        "nope.json",
        "--permissions",
        "permissions.ts",
        "--json",
      ],
      { cwd: dir },
    );
    expect(missing.code).toBe(2);
    writeFileSync(join(dir, "bad.yaml"), "- just\n- a list\n");
    const bad = await run(
      [
        "openapi",
        "annotate",
        "--doc",
        "bad.yaml",
        "--permissions",
        "permissions.ts",
        "--json",
      ],
      { cwd: dir },
    );
    expect(bad.code).toBe(2);
    writeFileSync(join(dir, "broken.json"), "{ not: [valid");
    const broken = await run(
      [
        "openapi",
        "annotate",
        "--doc",
        "broken.json",
        "--permissions",
        "permissions.ts",
        "--json",
      ],
      { cwd: dir },
    );
    expect(broken.code).toBe(2);
  });

  it("reports an operation with no permission, several, an unknown one or a malformed extension", async () => {
    const dir = workdir({
      "/a": { get: { operationId: "a" } },
      "/b": {
        get: {
          operationId: "b",
          "x-permdock-permissions": ["post.read", "post.list"],
        },
      },
      "/c": {
        get: { operationId: "c", "x-permdock-permissions": ["nope.nothing"] },
      },
      "/d": { get: { operationId: "d", "x-permdock-permissions": 5 } },
    });
    const result = await annotate(dir);
    for (const code of [
      "operation-no-permission",
      "operation-several-permissions",
      "operation-unknown-permission",
      "operation-invalid-extension",
    ]) {
      expect(result.stdout).toContain(code);
    }
  });

  it("reads oauth scopes and names an unknown permission", async () => {
    const dir = workdir({
      "/e": {
        get: {
          operationId: "e",
          "x-permdock-permissions": ["post.read"],
          "x-permdock-oauthScopes": ["posts:read"],
        },
      },
    });
    expect((await annotate(dir)).code).toBe(0);
    const bad = workdir({
      "/f": {
        get: { operationId: "f", "x-permdock-permissions": ["ghost.thing"] },
      },
    });
    expect((await annotate(bad)).stdout).toContain("ghost.thing");
    expect(readFileSync(join(dir, "operations.ts"), "utf8")).toContain(
      'oauthScopes: ["posts:read"]',
    );
  });

  it("fails closed on x-authorization and names its replacement", async () => {
    const result = await annotate(
      workdir({
        "/f": {
          get: {
            operationId: "f",
            "x-authorization": { permission: "post.read", check: "handler" },
          },
        },
      }),
    );
    expect(result.stdout).toContain("operation-removed-extension");
    expect(result.stdout).toContain("x-permdock-permissions");
  });

  it("fails closed on x-oauth-scopes and names its replacement", async () => {
    const result = await annotate(
      workdir({
        "/f": {
          get: {
            operationId: "f",
            "x-permdock-permissions": ["post.read"],
            "x-oauth-scopes": ["posts:read"],
          },
        },
      }),
    );
    expect(result.stdout).toContain("operation-removed-extension");
    expect(result.stdout).toContain("x-permdock-oauthScopes");
  });

  it("emits named entries records with overlapping scope routes, private handlers, mixed methods and relative permissions import", async () => {
    const dir = workdir({
      "/v1/orgs/{orgId}/posts": {
        get: {
          operationId: "listPosts",
          "x-permdock-permissions": ["post.list"],
        },
        post: {
          operationId: "createPost",
          "x-permdock-permissions": ["post.create"],
          "x-permdock-enforcement": "handler",
          "x-permdock-oauthScopes": ["posts:write"],
        },
      },
      "/v1/me": {
        get: { operationId: "getMe", "x-permdock-permissions": ["post.read"] },
      },
      "/v1/status": { get: { operationId: "getStatus" } },
    });
    mkdirSync(join(dir, "src/permdock"), { recursive: true });
    cpSync(
      join(dir, "permissions.ts"),
      join(dir, "src/permdock/permissions.ts"),
    );
    mkdirSync(join(dir, "app/api/v1/orgs/[orgId]/posts"), { recursive: true });
    mkdirSync(join(dir, "app/api/v1/me"), { recursive: true });
    mkdirSync(join(dir, "app/api/v1/status"), { recursive: true });
    mkdirSync(join(dir, "app/api/v1/admin/users"), { recursive: true });
    mkdirSync(join(dir, "app/api/v1/mixed"), { recursive: true });

    writeFileSync(
      join(dir, "app/api/v1/orgs/[orgId]/posts/route.ts"),
      [
        "/** @permission post.list */",
        "export const GET = withApiRoute(async () => new Response());",
        "/**",
        " * @permission post.create",
        " * @permissionCheck handler",
        " * @oauthScopes posts:write",
        " */",
        "export const POST = withApiRoute(async () => new Response());",
      ].join("\n"),
    );
    writeFileSync(
      join(dir, "app/api/v1/me/route.ts"),
      "/** @permission post.read */\nexport const GET = withApiRoute(async () => new Response());\n",
    );
    writeFileSync(
      join(dir, "app/api/v1/status/route.ts"),
      "export const GET = withApiRoute(async () => new Response());\n",
    );
    writeFileSync(
      join(dir, "app/api/v1/admin/users/route.ts"),
      "/** @permission post.read */\nexport const GET = withApiRoute(async () => new Response());\n",
    );
    writeFileSync(
      join(dir, "app/api/v1/mixed/route.ts"),
      [
        'export const GET = withApiRoute(async () => new Response(), { authorization: "public" });',
        'export const POST = withApiRoute(async () => new Response(), { policy: "user" });',
      ].join("\n"),
    );

    writeFileSync(
      join(dir, "permdock.config.ts"),
      `export default {
  permissions: "./src/permdock/permissions.ts",
  openapi: {
    tenantPaths: ["/v1/orgs/{orgId}"],
    annotate: {
      output: "entries",
      out: "src/generated/api-operations.ts",
      onNoPermission: "skip",
      requireOperationId: true,
      handlerEnforcementScope: "tenant",
      routes: ["app/api/v1/**/route.ts"],
      routesBase: "/api",
      exports: {
        identityEntries: {
          select: (op) => op.inDocument && op.permission !== undefined && !op.tenant,
        },
        scopeEntries: {
          shape: "scope",
          select: (op) =>
            op.route !== undefined &&
            op.route.declarationSource.includes("withApiRoute(") &&
            !/authorization:\\s*"public"/u.test(op.route.declarationSource) &&
            !(op.inDocument && op.tenant && op.permission !== undefined && op.enforcement === "kernel"),
        },
        tenantEntries: {
          select: (op) => op.inDocument && op.permission !== undefined && op.tenant,
        },
      },
    },
  },
};
`,
    );

    const dry = await run(
      ["openapi", "annotate", "--doc", "openapi.json", "--dry-run"],
      { cwd: dir },
    );
    expect(dry.code).toBe(0);
    expect(dry.stdout).toContain("would write src/generated/api-operations.ts");
    expect(() =>
      readFileSync(join(dir, "src/generated/api-operations.ts")),
    ).toThrow("ENOENT");

    const stale = await run(
      ["openapi", "annotate", "--doc", "openapi.json", "--check"],
      { cwd: dir },
    );
    expect(stale.code).toBe(1);

    const written = await run(
      ["openapi", "annotate", "--doc", "openapi.json", "--json"],
      { cwd: dir },
    );
    expect(written.code).toBe(0);
    const data = jsonData(written.stdout);
    expect(data.exports).toStrictEqual({
      identityEntries: 1,
      scopeEntries: 5,
      tenantEntries: 2,
    });

    const text = readFileSync(
      join(dir, "src/generated/api-operations.ts"),
      "utf8",
    );
    expect(text).toContain(
      'import type { OperationEntry } from "permdock/openapi";',
    );
    expect(text).toContain(
      'import { permissions } from "../permdock/permissions.ts";',
    );
    expect(text).toContain("export const tenantEntries = {");
    expect(text).toContain('"GET /v1/orgs/{orgId}/posts": {');
    expect(text).toContain('"POST /v1/orgs/{orgId}/posts": {');
    expect(text).toContain('    enforcement: "handler",');
    expect(text).toContain('    oauthScopes: ["posts:write"],');
    expect(text).toContain("export const identityEntries = {");
    expect(text).toContain('"GET /v1/me": {');
    expect(text).toContain("export const scopeEntries = {");
    expect(text).toContain('"POST /v1/orgs/{orgId}/posts": {},');
    expect(text).toContain('"GET /v1/me": {},');
    expect(text).toContain('"GET /v1/status": {},');
    expect(text).toContain('"GET /v1/admin/users": {},');
    expect(text).toContain('"POST /v1/mixed": {},');
    expect(text).not.toContain('"GET /v1/mixed":');
    expect(text).not.toContain('"GET /v1/orgs/{orgId}/posts": {}');

    const current = await run(
      ["openapi", "annotate", "--doc", "openapi.json", "--check"],
      { cwd: dir },
    );
    expect(current.code).toBe(0);
  });

  it("rejects missing operationIds, non-tenant handler enforcement, parse errors, duplicates and conflicts before writing", async () => {
    const dir = workdir({
      "/v1/me": {
        get: {
          "x-permdock-permissions": ["post.read"],
          "x-permdock-enforcement": "handler",
        },
      },
      "/v1/orgs/{orgId}/posts": {
        get: {
          operationId: "listPosts",
          "x-permdock-permissions": ["post.list"],
        },
      },
    });
    mkdirSync(join(dir, "app/api/v1/orgs/[orgId]/posts"), { recursive: true });
    mkdirSync(join(dir, "app/api/v1/(a)/dup"), { recursive: true });
    mkdirSync(join(dir, "app/api/v1/(b)/dup"), { recursive: true });
    mkdirSync(join(dir, "app/api/v1/broken"), { recursive: true });

    writeFileSync(
      join(dir, "app/api/v1/orgs/[orgId]/posts/route.ts"),
      "/** @permission post.delete */\nexport const GET = () => new Response();\n",
    );
    writeFileSync(
      join(dir, "app/api/v1/(a)/dup/route.ts"),
      "export const GET = () => new Response();\n",
    );
    writeFileSync(
      join(dir, "app/api/v1/(b)/dup/route.ts"),
      "export const GET = () => new Response();\n",
    );
    writeFileSync(
      join(dir, "app/api/v1/broken/route.ts"),
      "export const GET = (\n",
    );
    writeFileSync(
      join(dir, "permdock.config.ts"),
      `export default {
  permissions: "./permissions.ts",
  openapi: {
    tenantPaths: ["/v1/orgs/{orgId}"],
    annotate: {
      output: "entries",
      out: "entries.ts",
      requireOperationId: true,
      handlerEnforcementScope: "tenant",
      routes: ["app/api/v1/**/route.ts"],
      routesBase: "/api",
      exports: {
        all: { select: () => true },
      },
    },
  },
};
`,
    );

    const result = await run(["openapi", "annotate", "--doc", "openapi.json"], {
      cwd: dir,
    });
    expect(result.code).toBe(1);
    expect(result.stdout).toContain("error  operation-id-missing");
    expect(result.stdout).toContain("error  operation-handler-not-tenant");
    expect(result.stdout).toContain("error  route-parse-error");
    expect(result.stdout).toContain("error  route-duplicate");
    expect(result.stdout).toContain("error  operation-declaration-conflict");
    expect(() => readFileSync(join(dir, "entries.ts"))).toThrow("ENOENT");
  });

  it("rejects invalid openapi.annotate config values", async () => {
    const cases: readonly string[] = [
      `{ output: "entries", exports: {} }`,
      `{ output: "other" }`,
      `{ onNoPermission: "warn" }`,
      `{ handlerEnforcementScope: "global" }`,
      `{ requireOperationId: "yes" }`,
      `{ routes: [123] }`,
      `{ routesBase: 42 }`,
      `{ permissionsImport: "" }`,
      `{ output: "entries", exports: { "not-an-id": { select: () => true } } }`,
      `{ output: "entries", exports: { valid: { select: "nope" } } }`,
      `{ output: "entries", exports: { valid: { select: () => true, shape: "other" } } }`,
    ];
    for (const annotateBody of cases) {
      const dir = workdir();
      writeFileSync(
        join(dir, "permdock.config.ts"),
        `export default { permissions: "./permissions.ts", openapi: { annotate: ${annotateBody} } };\n`,
      );
      const result = await run(
        ["openapi", "annotate", "--doc", "openapi.json", "--json"],
        { cwd: dir },
      );
      expect(result.code).toBe(2);
      expect(jsonError(result.stderr)).toMatchObject({
        reason: "config_invalid",
      });
    }
  });

  it("rejects enforcement and scope conflicts and failing select callbacks before writing", async () => {
    const dir = workdir({
      "/v1/posts": {
        post: {
          operationId: "createPost",
          "x-permdock-permissions": ["post.create"],
          "x-permdock-oauthScopes": ["posts:read"],
        },
      },
    });
    mkdirSync(join(dir, "app/api/v1/posts"), { recursive: true });
    writeFileSync(
      join(dir, "app/api/v1/posts/route.ts"),
      [
        "/**",
        " * @permission post.create",
        " * @permissionCheck handler",
        " * @oauthScopes posts:write",
        " */",
        "export const POST = () => new Response();",
      ].join("\n"),
    );
    writeFileSync(
      join(dir, "permdock.config.ts"),
      `export default {
  permissions: "./permissions.ts",
  openapi: {
    annotate: {
      output: "entries",
      out: "entries.ts",
      routes: ["app/api/v1/**/route.ts"],
      routesBase: "/api",
      exports: {
        broken: {
          select: () => {
            throw new Error("boom");
          },
        },
      },
    },
  },
};
`,
    );
    const result = await run(["openapi", "annotate", "--doc", "openapi.json"], {
      cwd: dir,
    });
    expect(result.code).toBe(1);
    expect(result.stdout).toContain("operation-declaration-conflict");
    expect(result.stdout).toContain("@permissionCheck 'handler'");
    expect(result.stdout).toContain("@oauthScopes [posts:write]");
    expect(result.stdout).toContain("operation-select-error");
    expect(() => readFileSync(join(dir, "entries.ts"))).toThrow("ENOENT");
  });
});
