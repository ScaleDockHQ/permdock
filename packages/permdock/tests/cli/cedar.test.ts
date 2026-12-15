import { describe, expect, it } from "vitest";
import { z } from "zod";

import { cedarFindings } from "../../src/cli/cedar/check.ts";
import { cedarRules } from "../../src/cli/cedar/policies.ts";
import { cedarSchema } from "../../src/cli/cedar/schema.ts";
import {
  allow,
  authenticated,
  definePermissions,
  definePolicy,
  deny,
  principal,
  resource,
  role,
} from "../../src/index.ts";

const Post = z.object({
  id: z.string(),
  authorId: z.string(),
  views: z.int(),
  rating: z.number(),
  pinned: z.boolean().nullable(),
  tags: z.array(z.string()),
  seo: z.object({ title: z.string() }).optional(),
});

const permissions = definePermissions({
  post: resource(Post, {
    id: "id",
    actions: ["read", "update", "delete", "publish"],
    collection: ["create"],
  }),
  comment: resource(z.object({ id: z.string(), postId: z.string() }), {
    id: "id",
    parent: { field: "postId", resource: "post" },
    actions: ["read"],
  }),
});

const policy = definePolicy(permissions, {
  roles: [
    role("admin", [
      allow(permissions.post.read),
      allow(permissions.post.update),
      allow(permissions.post.delete, { approval: "human" }),
      allow(permissions.comment.read),
    ]),
    role("member", [
      allow(permissions.post.read),
      allow(permissions.post.update, { where: { authorId: principal.id } }),
    ]),
    role("guest", [allow(permissions.post.read), deny(permissions.post.read)]),
  ],
  subject: (user: { readonly id: string } | null) => user,
});

const ALL = { op: "All" };
const act = (id: string) => ({ op: "==", entity: { type: "Action", id } });
const inRole = (id: string) => ({ op: "in", entity: { type: "Role", id } });
const roleTest = (id: string) => ({
  in: {
    left: { Var: "principal" },
    right: { Value: { __entity: { type: "Role", id } } },
  },
});

type PolicyJson = Readonly<Record<string, unknown>>;

function permit(overrides: PolicyJson): PolicyJson {
  return {
    effect: "permit",
    principal: ALL,
    action: ALL,
    resource: ALL,
    conditions: [],
    ...overrides,
  };
}

function find(
  policies: Readonly<Record<string, PolicyJson>>,
  rest: PolicyJson = {},
  namespace = "",
) {
  return cedarFindings(
    policy,
    cedarRules({ staticPolicies: policies, ...rest }, namespace),
  ).map((finding) =>
    [finding.reason, finding.permission, finding.roles?.join("+")]
      .filter((part) => part !== undefined)
      .join(" "),
  );
}

describe(cedarFindings, () => {
  it("reports a permit for a role PermDock never allows", () => {
    expect(
      find({
        p0: permit({ principal: inRole("member"), action: act("post.delete") }),
      }),
    ).toStrictEqual(["denied post.delete member"]);
  });

  it("reports a permit to everybody for each role that is denied", () => {
    expect(find({ p0: permit({ action: act("post.publish") }) })).toStrictEqual(
      ["denied post.publish admin+member+guest"],
    );
  });

  it("reports a permit to everybody when only holders of a role are allowed", () => {
    const only = definePermissions({
      post: resource({ id: "id", actions: ["delete"] }),
    });
    const open = cedarRules({ staticPolicies: { p0: permit({}) } }, "");
    const user = cedarRules(
      {
        staticPolicies: {
          p0: permit({
            principal: { op: "==", entity: { type: "User", id: "u1" } },
          }),
        },
      },
      "",
    );
    for (const roles of [[], [role("admin", [allow(only.post.delete)])]]) {
      const checked = definePolicy(only, {
        roles,
        subject: (person: { readonly id: string }) => person,
      });
      expect(cedarFindings(checked, open)).toMatchObject([
        {
          reason: "denied",
          severity: "error",
          roles: [],
          message: expect.stringContaining("a principal without a role"),
        },
      ]);
      expect(cedarFindings(checked, user)).toMatchObject([
        { reason: roles.length === 0 ? "denied" : "unresolved" },
      ]);
    }
    const everyone = definePolicy(only, {
      roles: [],
      grants: [allow(only.post.delete, { to: authenticated() })],
      subject: (person: { readonly id: string }) => person,
    });
    expect(cedarFindings(everyone, open)).toStrictEqual([]);
  });

  it("reports a permit for a role an unconditional deny stops", () => {
    expect(
      find({
        p0: permit({ principal: inRole("guest"), action: act("post.read") }),
      }),
    ).toStrictEqual(["denied post.read guest"]);
  });

  it("reports a permit whose condition only narrows the rows", () => {
    expect(
      find({
        p0: permit({
          principal: inRole("member"),
          action: act("post.delete"),
          conditions: [{ kind: "when", body: { Var: "context" } }],
        }),
      }),
    ).toStrictEqual(["denied post.delete member"]);
  });

  it("does not let a role test behind || narrow the policy", () => {
    const either = {
      "||": { left: roleTest("admin"), right: { Var: "context" } },
    };
    expect(
      find({
        p0: permit({
          action: act("comment.read"),
          conditions: [{ kind: "when", body: either }],
        }),
      }),
    ).toStrictEqual(["denied comment.read member+guest"]);
  });

  it("reports names the catalog and the policy do not have", () => {
    expect(
      find({
        p0: permit({ principal: inRole("owner"), action: act("post.nuke") }),
        p1: permit({
          effect: "forbid",
          principal: inRole("guest"),
          action: act("post.archive"),
        }),
      }),
    ).toStrictEqual(["unknown-action", "unknown-role owner", "unknown-action"]);
  });

  it("reports a permit of one user no role could act as", () => {
    const user = { op: "==", entity: { type: "User", id: "u1" } };
    expect(
      find({
        p0: permit({ principal: user, action: act("post.publish") }),
        p1: permit({ principal: user, action: act("comment.read") }),
      }),
    ).toStrictEqual(["denied post.publish", "unresolved comment.read"]);
  });

  it("reports what a linked template permits and ignores an unlinked one", () => {
    const templates = {
      t0: permit({
        principal: { op: "in", slot: "?principal" },
        action: act("post.delete"),
      }),
    };
    expect(find({}, { templates })).toStrictEqual([]);
    expect(
      find(
        {},
        {
          templates,
          templateLinks: [
            {
              templateId: "t0",
              newId: "l0",
              values: { "?principal": { type: "Role", id: "member" } },
            },
          ],
        },
      ),
    ).toStrictEqual(["denied post.delete member"]);
  });

  it("warns when Cedar skips an approval or a row condition", () => {
    expect(
      find({
        p0: permit({ principal: inRole("admin"), action: act("post.delete") }),
        p1: permit({ principal: inRole("member"), action: act("post.update") }),
      }),
    ).toStrictEqual([
      "approval post.delete admin",
      "unconditional post.update member",
    ]);
  });

  it("accepts a policy that stays inside the policy", () => {
    expect(
      find({
        scope: permit({
          principal: inRole("admin"),
          resource: { op: "is", entity_type: "Comment" },
        }),
        when: permit({
          action: {
            op: "in",
            entities: [
              { type: "Action", id: "post.read" },
              { type: "Action", id: "post.update" },
            ],
          },
          conditions: [
            {
              kind: "when",
              body: {
                "&&": { left: roleTest("admin"), right: roleTest("admin") },
              },
            },
          ],
        }),
      }),
    ).toStrictEqual([]);
  });

  it("subtracts a forbid only when it always applies", () => {
    const p0 = permit({ action: act("post.publish") });
    const stop = permit({ effect: "forbid", action: act("post.publish") });
    expect(find({ p0, stop })).toStrictEqual([]);
    expect(
      find({
        p0,
        stop: {
          ...stop,
          conditions: [{ kind: "unless", body: roleTest("admin") }],
        },
      }),
    ).toStrictEqual(["denied post.publish admin+member+guest"]);
  });

  it("reads the types of its namespace only", () => {
    const scoped = {
      p0: permit({
        principal: { op: "in", entity: { type: "App::Role", id: "member" } },
        action: { op: "==", entity: { type: "App::Action", id: "post.read" } },
      }),
    };
    expect(find(scoped, {}, "App")).toStrictEqual([]);
    expect(find(scoped)).toStrictEqual(["unknown-action"]);
  });
});

describe(cedarRules, () => {
  it.each([
    ["a document that is no policy set", []],
    ["an unknown effect", { staticPolicies: { p: { effect: "maybe" } } }],
    [
      "an unknown operator",
      { staticPolicies: { p: permit({ principal: { op: "near" } }) } },
    ],
    [
      "an unfilled slot",
      {
        staticPolicies: {
          p: permit({ principal: { op: "in", slot: "?principal" } }),
        },
      },
    ],
    [
      "a link to a missing template",
      {
        staticPolicies: {},
        templateLinks: [{ templateId: "t", newId: "l", values: {} }],
      },
    ],
  ])("rejects %s", (_name, document) => {
    expect(() => cedarRules(document, "")).toThrow(/^PermDock CLI: /u);
  });
});

describe(cedarSchema, () => {
  it("refuses two resources with one entity type", () => {
    const clash = definePermissions({
      user: resource(z.object({ id: z.string() }), {
        id: "id",
        actions: ["read"],
      }),
    });
    expect(() => cedarSchema(clash, "")).toThrow(
      /'user' and the principal both map to the Cedar entity type 'User'/u,
    );
  });

  it("writes entity types and actions, and lists what Cedar has no type for", () => {
    const { schema, leftOut } = cedarSchema(permissions, "App");
    expect(leftOut).toStrictEqual(["post.rating"]);
    expect(schema["App"]?.entityTypes).toStrictEqual({
      User: { memberOfTypes: ["Role"] },
      Role: {},
      Comment: {
        memberOfTypes: ["Post"],
        shape: {
          type: "Record",
          attributes: {
            id: { type: "String", required: true },
            postId: { type: "String", required: true },
          },
        },
      },
      Post: {
        shape: {
          type: "Record",
          attributes: {
            id: { type: "String", required: true },
            authorId: { type: "String", required: true },
            views: { type: "Long", required: true },
            pinned: { type: "Boolean", required: false },
            tags: { type: "Set", element: { type: "String" }, required: true },
            seo: {
              type: "Record",
              attributes: { title: { type: "String", required: true } },
              required: false,
            },
          },
        },
      },
    });
    expect(Object.keys(schema["App"]?.actions ?? {})).toStrictEqual([
      "comment.read",
      "post.create",
      "post.delete",
      "post.publish",
      "post.read",
      "post.update",
    ]);
    expect(schema["App"]?.actions["post.read"]).toStrictEqual({
      appliesTo: {
        principalTypes: ["User"],
        resourceTypes: ["Post"],
        context: { type: "Record", attributes: {} },
      },
    });
  });
});
