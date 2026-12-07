import type { AuthInfo } from "@modelcontextprotocol/server";

import { Client } from "@modelcontextprotocol/client";
import { InMemoryTransport, McpServer } from "@modelcontextprotocol/server";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { McpPermDockOptions } from "../../src/mcp/index.ts";
import type { User } from "../fixtures/quick-start.ts";

import {
  memoryApprovalStore,
  resolveApproval,
} from "../../src/approvals/index.ts";
import {
  defineOperations,
  memoryApprovalPolicySource,
} from "../../src/index.ts";
import { APPROVAL_META_KEY, createPermDock } from "../../src/mcp/index.ts";
import {
  adminUser,
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

const idInput = z.object({ id: z.string() });
const byId = (args: { readonly id: string }) =>
  args.id === "p1" ? ownPost : otherPost;

const operations = defineOperations(permissions, {
  update_post: {
    permission: permissions.post.update,
    data: byId,
    meta: { risk: "high", effects: ["write"], tags: ["content"] },
  },
  publish_post: {
    permission: permissions.post.publish,
    data: byId,
    meta: { effects: ["write", "external"] },
  },
  list_posts: { permission: permissions.post.list },
});

const ALL_SCOPES = ["post:update", "post:publish", "post:list"] as const;

async function connect(
  server: McpServer,
  scopes: readonly string[] = ALL_SCOPES,
): Promise<Client> {
  const authInfo: AuthInfo = {
    token: "t",
    clientId: "mcp-tester",
    scopes: [...scopes],
  };
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const send = clientSide.send.bind(clientSide);
  clientSide.send = (message, options) =>
    send(message, { ...options, authInfo });
  await server.connect(serverSide);
  const client = new Client({ name: "tester", version: "1.0.0" });
  await client.connect(clientSide);
  return client;
}

function guardedServer(options: Partial<McpPermDockOptions<User>> = {}) {
  const server = new McpServer({ name: "posts", version: "1.0.0" });
  const guarded = createPermDock(policy, {
    subject: () => adminUser,
    operations,
    store: memoryApprovalStore(),
    ...options,
  }).protectServer(server);
  return { server, guarded };
}

const done = () => ({ content: [{ type: "text" as const, text: "done" }] });

describe("permdock/mcp tools that name an operation", () => {
  it.each([
    ["risk", { risk: ["high"], approval: "human" }],
    ["tags", { tags: ["content"], approval: "human" }],
    ["effects", { effects: ["write"], approval: "human" }],
  ] as const)(
    "asks for the approval a policy that matches meta.%s adds",
    async (_field, entry) => {
      const { server, guarded } = guardedServer({
        approvalPolicies: memoryApprovalPolicySource([entry]),
      });
      guarded.registerTool(
        "update_post",
        { operation: operations.update_post, inputSchema: idInput },
        done,
      );
      guarded.registerTool(
        "update_post_by_permission",
        {
          permission: permissions.post.update,
          inputSchema: idInput,
          data: byId,
        },
        done,
      );
      const client = await connect(server);

      const asked = await client.callTool({
        name: "update_post",
        arguments: { id: "p2" },
      });
      expect(asked.isError).toBe(true);
      expect(asked.structuredContent).toMatchObject({
        outcome: "approval-required",
        permission: "post.update",
        resource: { type: "post", id: "p2" },
      });

      const plain = await client.callTool({
        name: "update_post_by_permission",
        arguments: { id: "p2" },
      });
      expect(plain.isError).not.toBe(true);
    },
  );

  it("decides on the row the operation loads, or the config's own loader", async () => {
    const { server, guarded } = guardedServer({
      subject: () => ({ id: "u1", orgId: "o1", roles: ["member"] }),
    });
    guarded.registerTool(
      "update_post",
      { operation: operations.update_post, inputSchema: idInput },
      done,
    );
    guarded.registerTool(
      "update_own_post",
      {
        operation: operations.update_post,
        inputSchema: idInput,
        data: () => ownPost,
      },
      done,
    );
    const client = await connect(server);
    const call = (name: string, id: string) =>
      client.callTool({ name, arguments: { id } });

    expect((await call("update_post", "p1")).isError).not.toBe(true);
    expect((await call("update_post", "p2")).structuredContent).toMatchObject({
      outcome: "denied",
      permission: "post.update",
    });
    expect((await call("update_own_post", "p2")).isError).not.toBe(true);
  });

  it("sets openWorldHint from the external effect, under the tool's own annotations", async () => {
    const { server, guarded } = guardedServer();
    guarded.registerTool(
      "update_post",
      { operation: operations.update_post, inputSchema: idInput },
      done,
    );
    guarded.registerTool(
      "publish_post",
      { operation: operations.publish_post, inputSchema: idInput },
      done,
    );
    guarded.registerTool(
      "publish_closed",
      {
        operation: operations.publish_post,
        inputSchema: idInput,
        annotations: { openWorldHint: false },
      },
      done,
    );
    guarded.registerTool(
      "list_posts",
      { operation: operations.list_posts },
      done,
    );
    const client = await connect(server);
    const listed = await client.listTools();
    const hints = Object.fromEntries(
      listed.tools.map((tool) => [tool.name, tool.annotations?.openWorldHint]),
    );
    expect(hints).toStrictEqual({
      update_post: false,
      publish_post: true,
      publish_closed: false,
      list_posts: undefined,
    });
    expect(
      listed.tools.find((tool) => tool.name === "list_posts")?.annotations,
    ).toMatchObject({ readOnlyHint: true });
  });

  it("throws at registration for an operation it cannot bind", () => {
    const { guarded } = guardedServer();
    const register = (config: Record<string, unknown>) => () =>
      // SAFETY: the configs below are the invalid ones the types reject.
      guarded.registerTool("update_post", config as never, done);
    expect(
      register({
        operation: operations.update_post,
        permission: permissions.post.update,
      }),
    ).toThrow(/operation and permission/u);
    expect(
      register({ operation: operations.update_post, anyOf: true }),
    ).toThrow(/anyOf/u);
    expect(register({ operation: "update_post" })).toThrow(/operation/u);
    expect(
      register({
        operation: {
          name: "archive_post",
          permission: permissions.post.delete,
          meta: {},
        },
      }),
    ).toThrow(/archive_post.*operations/u);
    const bare = createPermDock(policy, {
      subject: () => adminUser,
    }).protectServer(new McpServer({ name: "posts", version: "1.0.0" }));
    expect(() =>
      bare.registerTool(
        "update_post",
        { operation: operations.update_post },
        done,
      ),
    ).toThrow(/operations/u);
    const procedures = createPermDock(policy, {
      subject: () => adminUser,
      operations,
    }).protectServer(new McpServer({ name: "posts", version: "1.0.0" }), {
      enforce: "procedure",
      permissionFor: () => permissions.post.update,
    });
    expect(() =>
      procedures.registerTool(
        "update_post",
        // SAFETY: a procedure tool config has no operation; the call must throw.
        { operation: operations.update_post } as never,
        done,
      ),
    ).toThrow(/procedure/u);
  });
});

function discoveryServer(options: Partial<McpPermDockOptions<User>> = {}) {
  const { server, guarded } = guardedServer(options);
  const ran: unknown[] = [];
  const registered = guarded.registerOperationTools({
    update_post: {
      inputSchema: idInput,
      handler: ({ id }) => {
        ran.push({ update: id });
        return { content: [{ type: "text", text: `updated ${id}` }] };
      },
    },
    publish_post: {
      inputSchema: idInput,
      handler: ({ id }) => {
        ran.push({ publish: id });
        return { content: [{ type: "text", text: `published ${id}` }] };
      },
    },
    list_posts: {
      handler: (input) => {
        ran.push({ list: input });
        return { content: [{ type: "text", text: "[]" }] };
      },
    },
  });
  return { server, guarded, ran, registered };
}

function text(result: { readonly content?: unknown }): string {
  // SAFETY: MCP tool results carry content as an array of blocks; only text blocks have text.
  const [first] = (result.content ?? []) as { readonly text?: string }[];
  return first?.text ?? "";
}

async function found(
  client: Client,
  args: Record<string, unknown> = {},
): Promise<string[]> {
  const result = await client.callTool({
    name: "search_operations",
    arguments: args,
  });
  expect(result.isError).not.toBe(true);
  // SAFETY: search_operations answers { operations, total } as structuredContent.
  const { operations: listed } = result.structuredContent as {
    readonly operations: readonly { readonly name: string }[];
  };
  return listed.map((entry) => entry.name);
}

const UNKNOWN =
  "Unknown operation. Call search_operations for the operations you may use.";

describe("permdock/mcp discovery tools", () => {
  it("registers the three tools as public ones", async () => {
    const { server, registered } = discoveryServer();
    expect(Object.keys(registered).toSorted()).toStrictEqual([
      "call_operation",
      "describe_operation",
      "search_operations",
    ]);
    const client = await connect(server, []);
    const listed = await client.listTools();
    expect(listed.tools.map((tool) => tool.name).toSorted()).toStrictEqual([
      "call_operation",
      "describe_operation",
      "search_operations",
    ]);
    expect(
      listed.tools.find((tool) => tool.name === "search_operations")
        ?.annotations,
    ).toMatchObject({ readOnlyHint: true });
  });

  it("searches name, title, description and tags, in declaration order", async () => {
    const { server } = discoveryServer();
    const client = await connect(server);
    expect(await found(client)).toStrictEqual([
      "update_post",
      "publish_post",
      "list_posts",
    ]);
    expect(await found(client, { query: "content" })).toStrictEqual([
      "update_post",
    ]);
    expect(await found(client, { query: "POST publish" })).toStrictEqual([
      "publish_post",
    ]);
    expect(await found(client, { query: "refund" })).toStrictEqual([]);
    const limited = await client.callTool({
      name: "search_operations",
      arguments: { limit: 1 },
    });
    expect(limited.structuredContent).toStrictEqual({
      operations: [
        {
          name: "update_post",
          risk: "high",
          effects: ["write"],
          tags: ["content"],
        },
      ],
      total: 3,
    });
    const invalid = await client.callTool({
      name: "search_operations",
      arguments: { limit: 0 },
    });
    expect(invalid.isError).toBe(true);
  });

  it("lists only the operations the caller may use", async () => {
    const member = discoveryServer({ subject: () => memberUser });
    expect(await found(await connect(member.server))).toStrictEqual([
      "update_post",
      "list_posts",
    ]);

    const narrow = discoveryServer();
    expect(
      await found(await connect(narrow.server, ["post:list"])),
    ).toStrictEqual(["list_posts"]);

    const agent = discoveryServer({
      actor: () => ({ id: "agent-7", kind: "agent", tools: ["publish_post"] }),
    });
    expect(await found(await connect(agent.server))).toStrictEqual([
      "publish_post",
    ]);

    const errors: unknown[] = [];
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    createPermDock(policy, {
      subject: () => adminUser,
      wrap: () => {
        throw new Error("instance unavailable");
      },
      operations,
    })
      .protectServer(server, (error) => {
        errors.push(error);
      })
      .registerOperationTools({ list_posts: { handler: done } });
    expect(await found(await connect(server))).toStrictEqual([]);
    expect(errors).toHaveLength(1);
  });

  it("describes an operation the caller may use, and no other", async () => {
    const { server } = discoveryServer({ subject: () => memberUser });
    const client = await connect(server);
    const described = await client.callTool({
      name: "describe_operation",
      arguments: { name: "update_post" },
    });
    expect(described.structuredContent).toMatchObject({
      name: "update_post",
      permission: "post.update",
      risk: "high",
      effects: ["write"],
      tags: ["content"],
      inputSchema: {
        type: "object",
        properties: { id: { type: "string" } },
        required: ["id"],
      },
    });
    const bare = await client.callTool({
      name: "describe_operation",
      arguments: { name: "list_posts" },
    });
    expect(bare.structuredContent).toStrictEqual({
      name: "list_posts",
      permission: "post.list",
    });

    for (const name of ["publish_post", "drop_database", "__proto__"]) {
      const hidden = await client.callTool({
        name: "describe_operation",
        arguments: { name },
      });
      expect(hidden.isError).toBe(true);
      expect(text(hidden)).toBe(UNKNOWN);
      expect(hidden.structuredContent).toBeUndefined();
    }
  });

  it("runs call_operation behind the check of a direct call", async () => {
    const { server, ran } = discoveryServer({ subject: () => memberUser });
    const client = await connect(server);
    const call = (name: string, input?: unknown) =>
      client.callTool({
        name: "call_operation",
        arguments: input === undefined ? { name } : { name, input },
      });

    const granted = await call("update_post", { id: "p1" });
    expect(text(granted)).toBe("updated p1");

    const denied = await call("update_post", { id: "p2" });
    expect(denied.isError).toBe(true);
    expect(denied.structuredContent).toMatchObject({
      outcome: "denied",
      permission: "post.update",
      resource: { type: "post", id: "p2" },
    });

    const notGranted = await call("publish_post", { id: "p1" });
    expect(notGranted.structuredContent).toMatchObject({
      outcome: "denied",
      permission: "post.publish",
    });

    for (const name of ["drop_database", "constructor"]) {
      const unknown = await call(name, { id: "p1" });
      expect(unknown.isError).toBe(true);
      expect(text(unknown)).toBe(UNKNOWN);
    }

    expect(text(await call("list_posts", { ignored: true }))).toBe("[]");
    expect(ran).toStrictEqual([{ update: "p1" }, { list: undefined }]);
  });

  it("refuses call_operation input the operation's schema rejects", async () => {
    const { server, ran } = discoveryServer();
    const client = await connect(server);
    for (const input of [{ id: 7 }, {}, "p1", undefined]) {
      const invalid = await client.callTool({
        name: "call_operation",
        arguments:
          input === undefined
            ? { name: "update_post" }
            : { name: "update_post", input },
      });
      expect(invalid.isError).toBe(true);
      expect(text(invalid)).toMatch(/^Invalid input for update_post: /u);
      expect(text(invalid)).toContain("describe_operation");
    }
    const unnamed = await client.callTool({
      name: "call_operation",
      arguments: { input: { id: "p1" } },
    });
    expect(unnamed.isError).toBe(true);
    expect(ran).toStrictEqual([]);
  });

  it("checks the token scope and an agent actor's tools list by operation name", async () => {
    const narrow = discoveryServer();
    const client = await connect(narrow.server, ["post:list"]);
    const unscoped = await client.callTool({
      name: "call_operation",
      arguments: { name: "update_post", input: { id: "p1" } },
    });
    expect(unscoped.isError).toBe(true);
    expect(narrow.ran).toStrictEqual([]);

    const agent = discoveryServer({
      actor: () => ({ id: "agent-7", kind: "agent", tools: ["publish_post"] }),
    });
    const asAgent = await connect(agent.server);
    const refused = await asAgent.callTool({
      name: "call_operation",
      arguments: { name: "update_post", input: { id: "p1" } },
    });
    expect(refused.structuredContent).toMatchObject({
      outcome: "denied",
      denials: [{ reason: "agent-tool-not-delegated" }],
    });
    const allowed = await asAgent.callTool({
      name: "call_operation",
      arguments: { name: "publish_post", input: { id: "p1" } },
    });
    expect(text(allowed)).toBe("published p1");
    expect(agent.ran).toStrictEqual([{ publish: "p1" }]);
  });

  it("parks an approval a meta policy adds and resumes it for the same input", async () => {
    const store = memoryApprovalStore();
    const { server, ran } = discoveryServer({
      store,
      approvalPolicies: memoryApprovalPolicySource([
        { risk: ["high"], approval: "human" },
      ]),
    });
    const client = await connect(server);
    const parked = await client.callTool({
      name: "call_operation",
      arguments: { name: "update_post", input: { id: "p2" } },
    });
    expect(parked.structuredContent).toMatchObject({
      outcome: "approval-required",
      permission: "post.update",
    });
    // SAFETY: the approval-required result carries a token string in its structuredContent.
    const token = (parked.structuredContent as { readonly token: string })
      .token;
    await resolveApproval(store, token, {
      status: "approved",
      by: { principal: { id: "u9", roles: ["admin"] }, context: {} },
    });

    const swapped = await client.callTool({
      name: "call_operation",
      arguments: { name: "update_post", input: { id: "p1" } },
      _meta: { [APPROVAL_META_KEY]: token },
    });
    expect(swapped.isError).toBe(true);
    expect(ran).toStrictEqual([]);

    const resumed = await client.callTool({
      name: "call_operation",
      arguments: { name: "update_post", input: { id: "p2" } },
      _meta: { [APPROVAL_META_KEY]: token },
    });
    expect(text(resumed)).toBe("updated p2");
    expect(ran).toStrictEqual([{ update: "p2" }]);
  });

  it("throws at registration for tools it cannot bind", () => {
    const { guarded } = guardedServer();
    expect(() =>
      guarded.registerOperationTools({ archive_post: { handler: done } }),
    ).toThrow(/archive_post.*operations/u);
    expect(() =>
      guarded.registerOperationTools({
        // SAFETY: a tool without a handler, which the types reject and the call must too.
        update_post: { inputSchema: idInput } as never,
      }),
    ).toThrow(/update_post/u);
    const bare = createPermDock(policy, {
      subject: () => adminUser,
    }).protectServer(new McpServer({ name: "posts", version: "1.0.0" }));
    expect(() =>
      bare.registerOperationTools({ list_posts: { handler: done } }),
    ).toThrow(/operations option/u);
    const procedures = createPermDock(policy, {
      subject: () => adminUser,
      operations,
    }).protectServer(new McpServer({ name: "posts", version: "1.0.0" }), {
      enforce: "procedure",
      permissionFor: () => permissions.post.update,
    });
    expect(() =>
      // SAFETY: a procedure server declares no registerOperationTools; the call must throw.
      (procedures as unknown as typeof guarded).registerOperationTools({
        list_posts: { handler: done },
      }),
    ).toThrow(/procedure/u);
  });
});
