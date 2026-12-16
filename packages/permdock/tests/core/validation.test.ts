import type { StandardSchemaV1 } from "@standard-schema/spec";

import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { ResourceNode } from "../../src/core/permission-types.ts";

import { PermDockValidationError } from "../../src/core/errors.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { validateBoundary } from "../../src/core/validation.ts";

const Post = z.object({ id: z.string(), authorId: z.string() });
const permissions = definePermissions({
  post: resource(Post, { actions: ["update"], collection: ["create"] }),
});

describe(validateBoundary, () => {
  it("returns data when trusted and mode is boundary", () => {
    expect(
      validateBoundary(
        permissions.post.update,
        undefined,
        { id: 1 },
        "boundary",
        true,
      ),
    ).toStrictEqual({ id: 1 });
  });

  it("validates with Standard Schema and throws on invalid data", () => {
    expect(() =>
      validateBoundary(
        permissions.post.update,
        {
          name: "post",
          path: "post",
          schema: Post,
          id: "id",
          parent: undefined,
          links: {},
          relations: {},
          version: undefined,
          restricted: undefined,
          disclosure: "reveal",
          instanceActions: new Set(),
          collectionActions: new Set(),
        },
        { id: 1 },
        "always",
        true,
      ),
    ).toThrow(PermDockValidationError);
  });

  it("throws no-schema when validate is always", () => {
    expect(() =>
      validateBoundary(permissions.post.update, undefined, {}, "always", false),
    ).toThrow(/no schema/u);
  });

  it("rejects async schemas", () => {
    const asyncSchema = {
      "~standard": {
        version: 1 as const,
        vendor: "test",
        validate: () => Promise.resolve({ value: {} }),
      },
    };
    expect(() =>
      validateBoundary(
        permissions.post.update,
        {
          name: "post",
          path: "post",
          schema: asyncSchema,
          id: "id",
          parent: undefined,
          links: {},
          relations: {},
          version: undefined,
          restricted: undefined,
          disclosure: "reveal",
          instanceActions: new Set(),
          collectionActions: new Set(),
        },
        { id: "p1", authorId: "u1" },
        "always",
        false,
      ),
    ).toThrow(/async/u);
  });
});

/** The resource node of `post` with `schema`. */
function postNode(schema: StandardSchemaV1): ResourceNode {
  return {
    name: "post",
    path: "post",
    schema,
    id: "id",
    parent: undefined,
    links: {},
    relations: {},
    version: undefined,
    restricted: undefined,
    disclosure: "reveal",
    instanceActions: new Set(),
    collectionActions: new Set(),
  };
}

function codeOf(schema: StandardSchemaV1, data: unknown): string {
  try {
    validateBoundary(
      permissions.post.update,
      postNode(schema),
      data,
      "always",
      false,
    );
  } catch (error) {
    return error instanceof PermDockValidationError ? error.code : "other";
  }
  return "valid";
}

/** A post whose `authorId` getter throws on the reads `throws` lists. */
function throwingPost(throws: (read: number) => boolean): unknown {
  let reads = 0;
  return Object.defineProperty({ id: "p1" }, "authorId", {
    enumerable: true,
    get: () => {
      reads += 1;
      if (throws(reads)) {
        throw new Error("getter throws");
      }
      return "u1";
    },
  });
}

describe("data that throws while a sync schema reads it", () => {
  // Zod answers a sync parse that throws by trying its async path, so the
  // validator returns a Promise although the schema is sync.
  it("is invalid data, not an async schema", () => {
    expect(
      codeOf(
        Post,
        throwingPost(() => true),
      ),
    ).toBe("invalid-data");
    expect(
      codeOf(
        Post,
        throwingPost((read) => read === 1),
      ),
    ).toBe("invalid-data");
    expect(
      codeOf(
        Post,
        new Proxy(
          {},
          {
            get: () => {
              throw new Error("get throws");
            },
          },
        ),
      ),
    ).toBe("invalid-data");
    expect(
      codeOf(
        z.object({ id: z.string(), nested: z.object({ a: z.string() }) }),
        {
          id: "p1",
          nested: Object.defineProperty({}, "a", {
            get: () => {
              throw new Error("nested getter throws");
            },
          }),
        },
      ),
    ).toBe("invalid-data");
  });

  it("keeps async-schema for a schema that is async", () => {
    const refined = Post.refine(async () => true);
    expect(codeOf(refined, { id: "p1", authorId: "u1" })).toBe("async-schema");
    expect(
      codeOf(
        refined,
        throwingPost((read) => read === 1),
      ),
    ).toBe("async-schema");
    expect(
      codeOf(
        z.object({ at: z.date() }).refine(async () => true),
        { at: new Date(0) },
      ),
    ).toBe("async-schema");
  });

  it("denies from decide and answers false from can", () => {
    const policy = definePolicy(permissions, {
      subject: (user: { readonly id: string }) => ({
        id: user.id,
        roles: ["editor"],
      }),
      roles: [role("editor", [allow(permissions.post.update)])],
    });
    const permdock = getPermDockSync(policy, { id: "u1" });
    const row = throwingPost(() => true);
    // SAFETY: a row whose getter throws, on purpose.
    const post = row as { id: string; authorId: string };
    expect(permdock.decide(permissions.post.update, post)).toMatchObject({
      outcome: "denied",
      denials: [{ role: null, reason: "validation" }],
    });
    expect(permdock.can(permissions.post.update, post)).toBe(false);
  });
});
