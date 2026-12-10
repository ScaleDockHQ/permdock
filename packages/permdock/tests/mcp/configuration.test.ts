import type { AuthInfo } from "@modelcontextprotocol/server";

import { Client } from "@modelcontextprotocol/client";
import { InMemoryTransport, McpServer } from "@modelcontextprotocol/server";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { McpPermDockOptions } from "../../src/mcp/index.ts";
import type { User } from "../fixtures/quick-start.ts";

import { memoryApprovalStore } from "../../src/approvals/index.ts";
import { defineOperations } from "../../src/index.ts";
import { createPermDock } from "../../src/mcp/index.ts";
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
  update_post: { permission: permissions.post.update, data: byId },
  publish_post: { permission: permissions.post.publish, data: byId },
  list_posts: { permission: permissions.post.list },
});

const ALL_SCOPES = ["post:update", "post:publish", "post:list"] as const;

async function connect(server: McpServer, clientId = "mcp-tester") {
  const authInfo: AuthInfo = { token: "t", clientId, scopes: [...ALL_SCOPES] };
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const send = clientSide.send.bind(clientSide);
  clientSide.send = (message, options) =>
    send(message, { ...options, authInfo });
  await server.connect(serverSide);
  const client = new Client({ name: "tester", version: "1.0.0" });
  await client.connect(clientSide);
  return client;
}

function discoveryServer(options: Partial<McpPermDockOptions<User>> = {}) {
  const server = new McpServer({ name: "posts", version: "1.0.0" });
  const guarded = createPermDock(policy, {
    subject: () => adminUser,
    operations,
    store: memoryApprovalStore(),
    ...options,
  }).protectServer(server);
  const ran: string[] = [];
  const run = (label: string) => () => {
    ran.push(label);
    return { content: [{ type: "text" as const, text: label }] };
  };
  guarded.registerOperationTools({
    update_post: { inputSchema: idInput, handler: run("update") },
    publish_post: { inputSchema: idInput, handler: run("publish") },
    list_posts: { handler: run("list") },
  });
  return { server, guarded, ran };
}

async function found(client: Client): Promise<string[]> {
  const result = await client.callTool({
    name: "search_operations",
    arguments: {},
  });
  // SAFETY: search_operations answers { operations, total } as structuredContent.
  const { operations: listed } = result.structuredContent as {
    readonly operations: readonly { readonly name: string }[];
  };
  return listed.map((operation) => operation.name).toSorted();
}

function call(client: Client, name: string) {
  return client.callTool({
    name: "call_operation",
    arguments: { name, input: { id: "p1" } },
  });
}

describe("permdock/mcp configuration", () => {
  it("hides tools outside the configuration and denies them with not-in-configuration", async () => {
    const { server, ran } = discoveryServer({
      configuration: () => ({
        name: "Front desk",
        tools: ["list_posts", "update_post"],
      }),
    });
    const client = await connect(server);
    expect(await found(client)).toStrictEqual(["list_posts"]);

    const read = await call(client, "list_posts");
    expect(read.isError).not.toBe(true);

    const unlisted = await call(client, "publish_post");
    expect(unlisted.structuredContent).toMatchObject({
      outcome: "denied",
      denials: [
        {
          role: null,
          reason: "not-in-configuration",
          detail: { configuration: "Front desk" },
        },
      ],
    });
    expect(ran).toStrictEqual(["list"]);
  });

  it("denies a listed write until the configuration unblocks edit tools", async () => {
    const closed = discoveryServer({
      configuration: () => ({ name: "Reviewer", tools: ["update_post"] }),
    });
    const refused = await call(await connect(closed.server), "update_post");
    expect(refused.structuredContent).toMatchObject({
      denials: [
        {
          reason: "not-in-configuration",
          detail: { configuration: "Reviewer", editTools: false },
        },
      ],
    });
    expect(closed.ran).toStrictEqual([]);

    const open = discoveryServer({
      configuration: () => ({
        name: "Editor",
        tools: ["update_post"],
        editTools: true,
      }),
    });
    const client = await connect(open.server);
    expect(await found(client)).toStrictEqual(["update_post"]);
    const done = await call(client, "update_post");
    expect(done.isError).not.toBe(true);
    expect(open.ran).toStrictEqual(["update"]);
  });

  it("never widens what the caller's own grants allow", async () => {
    const { server, ran } = discoveryServer({
      subject: () => memberUser,
      configuration: () => ({
        name: "Everything",
        tools: ["update_post", "publish_post", "list_posts"],
        editTools: true,
      }),
    });
    const client = await connect(server);
    const refused = await call(client, "publish_post");
    expect(refused.structuredContent).toMatchObject({ outcome: "denied" });
    const reasons = JSON.stringify(refused.structuredContent);
    expect(reasons).not.toContain("not-in-configuration");
    expect(ran).toStrictEqual([]);
  });

  it("reads the configuration from the verified auth info per connection", async () => {
    const { server } = discoveryServer({
      configuration: (authInfo) =>
        authInfo.clientId === "reviewer"
          ? { name: "Reviewer", tools: ["list_posts"] }
          : undefined,
    });
    const reviewer = await connect(server, "reviewer");
    expect(await found(reviewer)).toStrictEqual(["list_posts"]);

    const other = discoveryServer({
      configuration: (authInfo) =>
        authInfo.clientId === "reviewer"
          ? { name: "Reviewer", tools: ["list_posts"] }
          : undefined,
    });
    expect(await found(await connect(other.server, "staff"))).toStrictEqual([
      "list_posts",
      "publish_post",
      "update_post",
    ]);
  });

  it("fails closed when the resolver throws or answers a wrong shape", async () => {
    const throwing = discoveryServer({
      configuration: () => {
        throw new Error("lookup failed");
      },
    });
    throwing.guarded.registerTool(
      "ping",
      { permission: permissions.post.list },
      () => ({ content: [{ type: "text", text: "pong" }] }),
    );
    const client = await connect(throwing.server);
    expect(await found(client)).toStrictEqual([]);
    const names = (await client.listTools()).tools.map((tool) => tool.name);
    expect(names).not.toContain("ping");
    const refused = await call(client, "list_posts");
    expect(refused.structuredContent).toMatchObject({
      denials: [{ reason: "not-in-configuration" }],
    });
    expect(throwing.ran).toStrictEqual([]);

    const malformed = discoveryServer({
      // SAFETY: a deliberately wrong shape, to prove the check.
      configuration: (() => ({ name: "", tools: "all" })) as never,
    });
    const other = await connect(malformed.server);
    expect((await call(other, "list_posts")).structuredContent).toMatchObject({
      denials: [{ reason: "not-in-configuration" }],
    });
  });

  it("filters a plain tool by name in tools/list and on call", async () => {
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const guarded = createPermDock(policy, {
      subject: () => adminUser,
      configuration: () => ({ name: "Read only", tools: ["list"] }),
    }).protectServer(server);
    guarded.registerTool("list", { permission: permissions.post.list }, () => ({
      content: [{ type: "text", text: "[]" }],
    }));
    guarded.registerTool(
      "publish",
      { permission: permissions.post.publish, data: () => ownPost },
      () => ({ content: [{ type: "text", text: "sent" }] }),
    );
    const client = await connect(server);
    const listed = await client.listTools();
    expect(listed.tools.map((tool) => tool.name)).toStrictEqual(["list"]);
    const refused = await client.callTool({ name: "publish", arguments: {} });
    expect(refused.structuredContent).toMatchObject({
      denials: [{ reason: "not-in-configuration" }],
    });
  });

  it("is refused with enforce: 'procedure', where the procedure decides", () => {
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const mcp = createPermDock(policy, {
      subject: () => adminUser,
      configuration: () => undefined,
    });
    expect(() =>
      mcp.protectServer(server, {
        enforce: "procedure",
        permissionFor: () => permissions.post.list,
      }),
    ).toThrow(/configuration/u);
  });
});
