import type { AuthInfo } from "@modelcontextprotocol/server";

import { Client } from "@modelcontextprotocol/client";
import { InMemoryTransport, McpServer } from "@modelcontextprotocol/server";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { McpPermDockOptions } from "../../src/mcp/index.ts";
import type { User } from "../fixtures/quick-start.ts";

import { memoryApprovalStore } from "../../src/approvals/index.ts";
import {
  defineOperations,
  memoryApprovalPolicySource,
} from "../../src/index.ts";
import { createPermDock } from "../../src/mcp/index.ts";
import {
  adminUser,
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

const authInfo: AuthInfo = {
  token: "t",
  clientId: "mcp-tester",
  scopes: ["post:update", "post:publish", "post:list"],
};

async function connect(server: McpServer): Promise<Client> {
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
