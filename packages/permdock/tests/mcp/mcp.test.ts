import type {
  AuthInfo,
  ClientCapabilities,
} from "@modelcontextprotocol/server";

import { Client } from "@modelcontextprotocol/client";
import {
  InMemoryTransport,
  McpServer,
  ResourceTemplate,
} from "@modelcontextprotocol/server";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { McpErrorContext } from "../../src/mcp/index.ts";

import {
  memoryApprovalStore,
  resolveApproval,
} from "../../src/approvals/index.ts";
import {
  actor,
  allow,
  assurance,
  definePolicy,
  deny,
} from "../../src/index.ts";
import {
  APPROVAL_META_KEY,
  createPermDock,
  subjectFromMcp,
} from "../../src/mcp/index.ts";
import { subjectFromSupabase } from "../../src/supabase/index.ts";
import * as scoped from "../fixtures/named-scopes.ts";
import {
  adminUser,
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

type Session = { authInfo: AuthInfo | undefined };

function auth(scopes: readonly string[], extra: Record<string, unknown> = {}) {
  return { token: "t", clientId: "mcp-tester", scopes: [...scopes], extra };
}

async function connect(
  server: McpServer,
  session: Session,
  capabilities: ClientCapabilities = {},
): Promise<{ readonly client: Client; readonly changes: () => number }> {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const send = clientSide.send.bind(clientSide);
  clientSide.send = (message, options) =>
    send(
      message,
      session.authInfo === undefined
        ? options
        : { ...options, authInfo: session.authInfo },
    );
  await server.connect(serverSide);
  const client = new Client(
    { name: "tester", version: "1.0.0" },
    { capabilities },
  );
  let changed = 0;
  client.setNotificationHandler("notifications/tools/list_changed", () => {
    changed += 1;
  });
  await client.connect(clientSide);
  return { client, changes: () => changed };
}

const idInput = z.object({ id: z.string() });
const byId = (args: { readonly id: string }) =>
  args.id === "p1" ? ownPost : otherPost;

function text(result: { readonly content?: unknown }): string {
  // SAFETY: MCP tool results carry content as an array of blocks; only text blocks have text.
  const [first] = (result.content ?? []) as { readonly text?: string }[];
  return first?.text ?? "";
}

async function names(client: Client): Promise<string[]> {
  const listed = await client.listTools(undefined, { cacheMode: "bypass" });
  return listed.tools.map((tool) => tool.name).toSorted();
}

function postServer(options: Parameters<typeof createPermDock>[1]) {
  const server = new McpServer({ name: "posts", version: "1.0.0" });
  const guarded = createPermDock(policy, options).protectServer(server);
  guarded.registerTool(
    "list_posts",
    { permission: permissions.post.list, description: "List posts" },
    () => ({ content: [{ type: "text", text: "[]" }] }),
  );
  guarded.registerTool(
    "update_post",
    {
      permission: permissions.post.update,
      title: "Update a post",
      inputSchema: idInput,
      outputSchema: z.object({ id: z.string() }),
      annotations: { idempotentHint: true },
      _meta: { "example.com/owner": "posts" },
      data: byId,
    },
    ({ id }) => ({
      content: [{ type: "text", text: `updated ${id}` }],
      structuredContent: { id },
    }),
  );
  guarded.registerTool(
    "publish_post",
    { permission: permissions.post.publish, inputSchema: idInput, data: byId },
    ({ id }) => ({ content: [{ type: "text", text: `published ${id}` }] }),
  );
  guarded.registerTool(
    "delete_post",
    { permission: permissions.post.delete, inputSchema: idInput, data: byId },
    ({ id }) => ({ content: [{ type: "text", text: `deleted ${id}` }] }),
  );
  return { server, guarded };
}

describe("permdock/mcp on @modelcontextprotocol/server 2", () => {
  it("runs a granted call and refuses a denied one with a Decision", async () => {
    const { server } = postServer({ subject: () => memberUser });
    const { client } = await connect(server, {
      authInfo: auth(["post:update"]),
    });

    const granted = await client.callTool({
      name: "update_post",
      arguments: { id: "p1" },
    });
    expect(granted.isError).not.toBe(true);
    expect(granted.structuredContent).toStrictEqual({ id: "p1" });

    const denied = await client.callTool({
      name: "update_post",
      arguments: { id: "p2" },
    });
    expect(denied.isError).toBe(true);
    expect(denied.structuredContent).toMatchObject({
      type: "https://permdock.com/problems/denied",
      title: "Permission denied",
      status: 403,
      outcome: "denied",
      permission: "post.update",
      resource: { type: "post", id: "p2" },
    });
    expect(text(denied)).toContain("Denied");
  });

  it("validates the object built from tool arguments before deciding", async () => {
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const guarded = createPermDock(policy, {
      subject: () => adminUser,
    }).protectServer(server);
    let ran = false;
    guarded.registerTool(
      "publish_post",
      {
        permission: permissions.post.publish,
        inputSchema: z.object({ id: z.string() }),
        data: (args: { readonly id: string }) => ({ id: args.id }),
      },
      () => {
        ran = true;
        return { content: [{ type: "text", text: "published" }] };
      },
    );
    const { client } = await connect(server, { authInfo: undefined });
    const result = await client.callTool({
      name: "publish_post",
      arguments: { id: "p2" },
    });
    expect(result.isError).toBe(true);
    expect(ran).toBe(false);
  });

  it("lists only tools the caller may use, with every registered field", async () => {
    const session: Session = {
      authInfo: auth(["post:list", "post:update", "post:publish"]),
    };
    let user: unknown = memberUser;
    const { server } = postServer({ subject: () => user });
    const { client } = await connect(server, session);

    expect(await names(client)).toStrictEqual(["list_posts", "update_post"]);
    const listed = await client.listTools(undefined, { cacheMode: "bypass" });
    const update = listed.tools.find((tool) => tool.name === "update_post");
    expect(update).toMatchObject({
      title: "Update a post",
      annotations: { idempotentHint: true },
      _meta: { "example.com/owner": "posts" },
      outputSchema: { type: "object" },
    });

    user = adminUser;
    expect(await names(client)).toStrictEqual([
      "list_posts",
      "publish_post",
      "update_post",
    ]);

    session.authInfo = auth(["post:list"]);
    expect(await names(client)).toStrictEqual(["list_posts"]);

    user = null;
    expect(await names(client)).toStrictEqual([]);
  });

  it("refuses a call outside the granted scopes and names every scope the operation needs", async () => {
    const { server, guarded } = postServer({ subject: () => memberUser });
    const registered = guarded.registerTool(
      "read_post",
      { permission: permissions.post.read, inputSchema: idInput, data: byId },
      () => ({ content: [{ type: "text", text: "read" }] }),
    );
    const { client } = await connect(server, {
      authInfo: {
        ...auth(["post:read"]),
        resource: new URL("https://mcp.example.com/mcp"),
      },
    });
    const refused = await client.callTool({
      name: "update_post",
      arguments: { id: "p1" },
    });
    expect(refused.isError).toBe(true);
    expect(refused.structuredContent).toMatchObject({
      type: "https://permdock.com/problems/denied",
      status: 403,
      outcome: "denied",
      error: "insufficient_scope",
      scope: "post:update",
      resource_metadata:
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
      www_authenticate:
        'Bearer error="insufficient_scope", scope="post:update", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"',
    });

    const request = {
      jsonrpc: "2.0" as const,
      id: 1,
      method: "tools/call",
      params: { name: "read_post" },
    };
    expect(
      await registered.scopeChallenge?.({
        request,
        authInfo: auth(["post:list"]),
      }),
    ).toStrictEqual({ scopes: ["post:read"] });
    expect(
      await registered.scopeChallenge?.({
        request,
        authInfo: auth(["post:read"]),
      }),
    ).toBeUndefined();
    expect(await registered.scopeChallenge?.({ request })).toBeUndefined();
  });

  it("skips the scope check without auth info unless it is required", async () => {
    const local = postServer({ subject: () => memberUser });
    const { client } = await connect(local.server, { authInfo: undefined });
    const granted = await client.callTool({
      name: "update_post",
      arguments: { id: "p1" },
    });
    expect(granted.isError).not.toBe(true);

    const strict = postServer({
      subject: () => memberUser,
      requireAuthInfo: true,
    });
    const strictClient = await connect(strict.server, { authInfo: undefined });
    const refused = await strictClient.client.callTool({
      name: "update_post",
      arguments: { id: "p1" },
    });
    expect(refused.isError).toBe(true);
    expect(await names(strictClient.client)).toStrictEqual([]);
  });

  it("parks an approval, resumes from _meta or the store, and consumes it once", async () => {
    const store = memoryApprovalStore();
    const { server } = postServer({ subject: () => memberUser, store });
    const { client } = await connect(server, {
      authInfo: auth(["post:delete"]),
    });

    const parked = await client.callTool({
      name: "delete_post",
      arguments: { id: "p1" },
    });
    expect(parked.isError).toBe(true);
    expect(parked.structuredContent).toMatchObject({
      outcome: "approval-required",
      permission: "post.delete",
    });
    // SAFETY: the approval-required result carries a token string in its structuredContent.
    const token = (parked.structuredContent as { readonly token: string })
      .token;
    await resolveApproval(store, token, {
      status: "approved",
      by: { principal: { id: "u2", roles: ["admin"] }, context: {} },
    });

    const resumed = await client.callTool({
      name: "delete_post",
      arguments: { id: "p1", token: "forged-by-the-model" },
      _meta: { [APPROVAL_META_KEY]: token },
    });
    expect(text(resumed)).toBe("deleted p1");

    const replayed = await client.callTool({
      name: "delete_post",
      arguments: { id: "p1" },
      _meta: { [APPROVAL_META_KEY]: token },
    });
    expect(replayed.isError).toBe(true);

    const again = await client.callTool({
      name: "delete_post",
      arguments: { id: "p1" },
    });
    expect(again.isError).toBe(true);
    expect(again.structuredContent).toMatchObject({
      outcome: "denied",
      denials: [{ detail: "approval-consumed" }],
    });
  });

  it("resumes without a token once the store holds the approval", async () => {
    const store = memoryApprovalStore();
    const { server } = postServer({ subject: () => memberUser, store });
    const { client } = await connect(server, {
      authInfo: auth(["post:delete"]),
    });
    await client.callTool({ name: "delete_post", arguments: { id: "p1" } });
    const { items } = await store.list({ status: "pending" });
    const [pending] = items;
    if (pending === undefined) {
      throw new Error("expected a pending approval");
    }
    await resolveApproval(store, pending.token, {
      status: "approved",
      by: { principal: { id: "u2", roles: ["admin"] }, context: {} },
    });
    const resumed = await client.callTool({
      name: "delete_post",
      arguments: { id: "p1" },
    });
    expect(text(resumed)).toBe("deleted p1");
  });

  it("answers an approval with input_required when the client takes URL elicitations", async () => {
    const store = memoryApprovalStore();
    const { server } = postServer({
      subject: () => memberUser,
      store,
      approval: { at: "https://app.example.com/approvals" },
    });
    const { client } = await connect(
      server,
      { authInfo: auth(["post:delete"]) },
      { elicitation: { url: {} } },
    );
    const asked: string[] = [];
    client.setRequestHandler("elicitation/create", async (request) => {
      const url = new URL("url" in request.params ? request.params.url : "");
      asked.push(`${url.origin}${url.pathname}`);
      await resolveApproval(store, url.searchParams.get("token") ?? "", {
        status: "approved",
        by: { principal: { id: "u2", roles: ["admin"] }, context: {} },
      });
      return { action: "accept" };
    });
    const resumed = await client.callTool({
      name: "delete_post",
      arguments: { id: "p1" },
    });
    expect(text(resumed)).toBe("deleted p1");
    expect(asked).toStrictEqual(["https://app.example.com/approvals"]);
  });

  it("keeps the plain approval refusal for a client without URL elicitation", async () => {
    const { server } = postServer({
      subject: () => memberUser,
      store: memoryApprovalStore(),
      approval: { at: "https://app.example.com/approvals" },
    });
    const { client } = await connect(server, {
      authInfo: auth(["post:delete"]),
    });
    const parked = await client.callTool({
      name: "delete_post",
      arguments: { id: "p1" },
    });
    expect(parked.structuredContent).toMatchObject({
      outcome: "approval-required",
      token: expect.any(String),
    });
    expect(parked.structuredContent).not.toHaveProperty("elicitation");
  });

  it("asks for a step-up with acr_values and max_age", async () => {
    const stepUpPolicy = definePolicy(permissions, {
      subject: (user: { readonly id: string } | null) =>
        user === null ? null : { id: user.id, roles: [] },
      grants: [
        allow(permissions.post.list, {
          to: assurance({ acr: "mfa", maxAge: 300 }),
        }),
      ],
    });
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    createPermDock(stepUpPolicy, {
      subject: () => ({ id: "u1" }),
      stepUp: { at: "https://app.example.com/reauth" },
    })
      .protectServer(server)
      .registerTool(
        "list_posts",
        { permission: permissions.post.list },
        () => ({ content: [{ type: "text", text: "[]" }] }),
      );

    const plain = await connect(server, { authInfo: auth(["post:list"]) });
    const refused = await plain.client.callTool({ name: "list_posts" });
    expect(refused.structuredContent).toMatchObject({
      error: "insufficient_user_authentication",
      acr_values: "mfa",
      max_age: 300,
      www_authenticate:
        'Bearer error="insufficient_user_authentication", acr_values="mfa", max_age="300"',
    });
    await server.close();

    await plain.client.close();
    await server.close();

    const urls: string[] = [];
    const eliciting = await connect(
      server,
      { authInfo: auth(["post:list"]) },
      { elicitation: { url: {} } },
    );
    eliciting.client.setRequestHandler(
      "elicitation/create",
      async (request) => {
        urls.push("url" in request.params ? request.params.url : "");
        return { action: "decline" };
      },
    );
    await eliciting.client
      .callTool({ name: "list_posts" })
      .catch(() => undefined);
    expect(urls[0]).toBe(
      "https://app.example.com/reauth?acr_values=mfa&max_age=300",
    );
  });

  it("refuses a token issued for another resource", async () => {
    const { server } = postServer({
      subject: () => memberUser,
      resource: "https://mcp.example.com/mcp",
    });
    const session: Session = {
      authInfo: {
        ...auth(["post:list"]),
        resource: new URL("https://other.example.com/mcp"),
      },
    };
    const { client } = await connect(server, session);
    expect(await names(client)).toStrictEqual([]);
    const refused = await client.callTool({ name: "list_posts" });
    expect(refused.structuredContent).toMatchObject({ error: "invalid_token" });

    session.authInfo = {
      ...auth(["post:list"]),
      resource: new URL("https://MCP.example.com/mcp"),
    };
    expect(await names(client)).toStrictEqual(["list_posts"]);
    session.authInfo = auth(["post:list"]);
    expect(await names(client)).toStrictEqual([]);
  });

  it("fills tool annotations the author left out from the permission", async () => {
    const { server } = postServer({ subject: () => adminUser });
    const { client } = await connect(server, {
      authInfo: auth(["post:list", "post:update", "post:delete"]),
    });
    const listed = await client.listTools(undefined, { cacheMode: "bypass" });
    const byName = new Map(listed.tools.map((tool) => [tool.name, tool]));
    expect(byName.get("list_posts")?.annotations).toStrictEqual({
      readOnlyHint: true,
    });
    expect(byName.get("update_post")?.annotations).toStrictEqual({
      readOnlyHint: false,
      idempotentHint: true,
    });
  });

  it("fails closed when the data loader throws or finds nothing", async () => {
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const guarded = createPermDock(policy, {
      subject: () => memberUser,
    }).protectServer(server);
    guarded.registerTool(
      "boom",
      {
        permission: permissions.post.read,
        inputSchema: idInput,
        data: () => {
          throw new Error("database down");
        },
      },
      () => ({ content: [{ type: "text", text: "read" }] }),
    );
    guarded.registerTool(
      "missing",
      {
        permission: permissions.post.read,
        inputSchema: idInput,
        data: () => null,
      },
      () => ({ content: [{ type: "text", text: "read" }] }),
    );
    const { client } = await connect(server, { authInfo: undefined });
    const boom = await client.callTool({
      name: "boom",
      arguments: { id: "p1" },
    });
    expect(boom.isError).toBe(true);
    expect(text(boom)).not.toContain("database down");
    const missing = await client.callTool({
      name: "missing",
      arguments: { id: "p1" },
    });
    expect(missing.structuredContent).toMatchObject({
      denials: [{ reason: "validation" }],
    });
  });

  it("reports a thrown loader to onError and keeps the refusal", async () => {
    const errors: McpErrorContext[] = [];
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const guarded = createPermDock(policy, {
      subject: () => memberUser,
    }).protectServer(server, (error, context) => {
      expect(error).toBeInstanceOf(Error);
      errors.push(context);
    });
    guarded.registerTool(
      "boom",
      {
        permission: permissions.post.read,
        inputSchema: idInput,
        data: () => {
          throw new Error("database down");
        },
      },
      () => ({ content: [{ type: "text", text: "read" }] }),
    );
    const { client } = await connect(server, { authInfo: undefined });
    const boom = await client.callTool({
      name: "boom",
      arguments: { id: "p1" },
    });
    expect(boom.isError).toBe(true);
    expect(text(boom)).not.toContain("database down");
    expect(errors).toStrictEqual([
      { permission: "post.read", name: "boom", tenant: null },
    ]);
  });

  it("ignores an onError sink that throws", async () => {
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const guarded = createPermDock(policy, {
      subject: () => memberUser,
    }).protectServer(server, () => {
      throw new Error("sink down");
    });
    guarded.registerTool(
      "boom",
      {
        permission: permissions.post.read,
        inputSchema: idInput,
        data: () => {
          throw new Error("database down");
        },
      },
      () => ({ content: [{ type: "text", text: "read" }] }),
    );
    const { client } = await connect(server, { authInfo: undefined });
    const boom = await client.callTool({
      name: "boom",
      arguments: { id: "p1" },
    });
    expect(boom.isError).toBe(true);
    expect(text(boom)).not.toContain("database down");
  });

  it("reports a failed approval input and keeps the refusal", async () => {
    const errors: McpErrorContext[] = [];
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const guarded = createPermDock(policy, {
      subject: () => memberUser,
      approval: { at: "https://app.example.com/approvals" },
      requestState: {
        mint: () => {
          throw new Error("codec down");
        },
      },
    }).protectServer(server, (_error, context) => {
      errors.push(context);
    });
    guarded.registerTool(
      "delete_post",
      { permission: permissions.post.delete, inputSchema: idInput, data: byId },
      ({ id }) => ({ content: [{ type: "text", text: `deleted ${id}` }] }),
    );
    const { client } = await connect(
      server,
      { authInfo: auth(["post:delete"]) },
      { elicitation: { url: {} } },
    );
    const refused = await client.callTool({
      name: "delete_post",
      arguments: { id: "p1" },
    });
    expect(refused.isError).toBe(true);
    expect(errors).toStrictEqual([
      { permission: "post.delete", name: "delete_post", tenant: null },
    ]);
  });

  it("never takes the subject from tool arguments", async () => {
    const { server } = postServer({
      subject: (authInfo) => authInfo.extra?.["subject"] ?? null,
    });
    const { client } = await connect(server, {
      authInfo: auth(["post:update"]),
    });
    const refused = await client.callTool({
      name: "update_post",
      arguments: { id: "p1", subject: { id: "u2", roles: ["admin"] } },
    });
    expect(refused.isError).toBe(true);
  });

  it("tells the client when a call changed the tools it may use", async () => {
    let user: unknown = memberUser;
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const guarded = createPermDock(policy, {
      subject: () => user,
    }).protectServer(server);
    guarded.registerTool(
      "promote_me",
      { permission: permissions.post.list },
      () => {
        user = adminUser;
        return { content: [{ type: "text", text: "promoted" }] };
      },
    );
    guarded.registerTool(
      "publish_post",
      {
        permission: permissions.post.publish,
        inputSchema: idInput,
        data: byId,
      },
      () => ({ content: [{ type: "text", text: "published" }] }),
    );
    const { client, changes } = await connect(server, { authInfo: undefined });
    expect(await names(client)).toStrictEqual(["promote_me"]);
    const before = changes();
    await client.callTool({ name: "promote_me", arguments: {} });
    await expect.poll(changes).toBeGreaterThan(before);
    expect(await names(client)).toStrictEqual(["promote_me", "publish_post"]);
  });

  it("guards resources and prompts, and their lists", async () => {
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const guarded = createPermDock(policy, {
      subject: () => memberUser,
    }).protectServer(server);
    guarded.registerResource(
      "post",
      new ResourceTemplate("posts://{id}", { list: undefined }),
      {
        permission: permissions.post.update,
        data: (_uri, variables) => byId({ id: String(variables["id"]) }),
      },
      (uri) => ({ contents: [{ uri: uri.href, text: "post body" }] }),
    );
    guarded.registerResource(
      "drafts",
      "posts://drafts",
      { permission: permissions.post.publish, data: () => ownPost },
      (uri) => ({ contents: [{ uri: uri.href, text: "drafts" }] }),
    );
    guarded.registerPrompt(
      "summarise",
      { permission: permissions.post.list, description: "Summarise posts" },
      () => ({ messages: [] }),
    );
    guarded.registerPrompt(
      "announce",
      { permission: permissions.post.publish },
      () => ({ messages: [] }),
    );
    const { client } = await connect(server, { authInfo: undefined });

    const read = await client.readResource({ uri: "posts://p1" });
    expect(read.contents[0]).toMatchObject({ text: "post body" });
    await expect(client.readResource({ uri: "posts://p2" })).rejects.toThrow(
      /Denied/u,
    );
    await expect(
      client.readResource({ uri: "posts://drafts" }),
    ).rejects.toThrow(/Denied/u);

    const resources = await client.listResources(undefined, {
      cacheMode: "bypass",
    });
    expect(resources.resources.map((resource) => resource.uri)).toStrictEqual(
      [],
    );
    const templates = await client.listResourceTemplates(undefined, {
      cacheMode: "bypass",
    });
    expect(
      templates.resourceTemplates.map((template) => template.uriTemplate),
    ).toStrictEqual(["posts://{id}"]);

    const prompts = await client.listPrompts(undefined, {
      cacheMode: "bypass",
    });
    expect(prompts.prompts.map((prompt) => prompt.name)).toStrictEqual([
      "summarise",
    ]);
    await expect(client.getPrompt({ name: "announce" })).rejects.toThrow(
      /Denied/u,
    );
    expect(await client.getPrompt({ name: "summarise" })).toMatchObject({
      messages: [],
    });
  });

  it("filters list handlers installed before protectServer", async () => {
    const server = new McpServer(
      { name: "posts", version: "1.0.0" },
      { capabilities: { tools: {} } },
    );
    const guarded = createPermDock(policy, {
      subject: () => memberUser,
    }).protectServer(server);
    guarded.registerTool(
      "publish_post",
      {
        permission: permissions.post.publish,
        inputSchema: idInput,
        data: byId,
      },
      () => ({ content: [{ type: "text", text: "published" }] }),
    );
    guarded.registerTool(
      "list_posts",
      { permission: permissions.post.list },
      () => ({ content: [{ type: "text", text: "[]" }] }),
    );
    const { client } = await connect(server, { authInfo: undefined });
    expect(await names(client)).toStrictEqual(["list_posts"]);
  });

  it("refuses to register a tool without a permission", () => {
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const guarded = createPermDock(policy, {
      subject: () => memberUser,
    }).protectServer(server);
    // SAFETY: deliberately omits the required permission to exercise fail-closed registration.
    expect(() =>
      guarded.registerTool("open", {} as never, () => ({ content: [] })),
    ).toThrow(TypeError);
  });

  it.each([
    [true, true],
    [false, false],
  ])(
    "with longRunning %s, a grant revoked while the handler runs refuses the result: %s",
    async (longRunning, refused) => {
      let row = ownPost;
      const server = new McpServer({ name: "posts", version: "1.0.0" });
      createPermDock(policy, { subject: () => memberUser })
        .protectServer(server)
        .registerTool(
          "rewrite_post",
          {
            permission: permissions.post.update,
            inputSchema: idInput,
            data: () => row,
            longRunning,
          },
          ({ id }) => {
            row = otherPost;
            return { content: [{ type: "text", text: `rewrote ${id}` }] };
          },
        );
      const { client } = await connect(server, {
        authInfo: auth(["post:update"]),
      });
      const result = await client.callTool({
        name: "rewrite_post",
        arguments: { id: "p1" },
      });
      expect(result.isError === true).toBe(refused);
      expect(text(result).startsWith("rewrote")).toBe(!refused);
    },
  );
});

describe(subjectFromMcp, () => {
  it("maps verified auth info to a principal, an mcp-client actor and a delegation", () => {
    const subject = subjectFromMcp(
      auth(["post:read", "post:update"], {
        sub: "u1",
        roles: ["member"],
        iss: "https://issuer.example",
      }),
    );
    expect(subject.principal).toMatchObject({ id: "u1", roles: ["member"] });
    expect(subject.actor).toStrictEqual({
      id: "mcp-tester",
      kind: "mcp-client",
    });
    expect(subject.delegation?.scopes).toStrictEqual([
      "post:read",
      "post:update",
    ]);
  });

  it("returns the anonymous subject for missing or malformed material", () => {
    expect(subjectFromMcp(undefined).principal).toBeNull();
    expect(subjectFromMcp({}).principal).toBeNull();
    // SAFETY: a numeric sub is deliberately malformed to exercise the anonymous fallback.
    expect(
      subjectFromMcp(auth([], { sub: 42 as unknown as string })).principal,
    ).toBeNull();
    expect(
      subjectFromMcp(auth([], { sub: "u1", plan: "gold" }), {
        schema: z.object({ plan: z.enum(["free", "pro"]) }),
      }).principal,
    ).toBeNull();
  });

  it("plugs into createPermDock as the subject", async () => {
    const { server } = postServer({ subject: subjectFromMcp });
    const { client } = await connect(server, {
      authInfo: auth(["post:update"], { sub: "u1", roles: ["member"] }),
    });
    const granted = await client.callTool({
      name: "update_post",
      arguments: { id: "p1" },
    });
    expect(granted.isError).not.toBe(true);
  });
});

describe("actorKind", () => {
  const appOnly = definePolicy(permissions, {
    roles: policy.roles,
    grants: [deny(permissions.post.update, { to: actor("oauth-client") })],
    subject: (user: typeof adminUser | null) =>
      user === null ? null : { id: user.id, roles: user.roles },
  });

  const updateServer = (
    actorKind?: string,
    overrides: Pick<
      Parameters<typeof createPermDock>[1],
      "actor" | "delegation"
    > = {},
  ) => {
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    createPermDock(appOnly, {
      subject: () => adminUser,
      ...(actorKind === undefined ? {} : { actorKind }),
      ...overrides,
    })
      .protectServer(server)
      .registerTool(
        "update_post",
        {
          permission: permissions.post.update,
          inputSchema: idInput,
          data: byId,
        },
        ({ id }) => ({ content: [{ type: "text", text: `updated ${id}` }] }),
      );
    return server;
  };

  it("decides the client under the configured kind", async () => {
    const session = { authInfo: auth(["post:update"]) };
    const byDefault = await connect(updateServer(), session);
    const asOAuth = await connect(updateServer("oauth-client"), session);
    const call = { name: "update_post", arguments: { id: "p1" } };
    expect((await byDefault.client.callTool(call)).isError).not.toBe(true);
    expect(await asOAuth.client.callTool(call)).toMatchObject({
      isError: true,
      structuredContent: { outcome: "denied" },
    });
  });

  it("takes the actor and the delegation from the actor and delegation options", async () => {
    const session = { authInfo: auth(["post:update"]) };
    const call = { name: "update_post", arguments: { id: "p1" } };
    const seen: unknown[] = [];
    const asOAuth = await connect(
      updateServer(undefined, {
        actor: (authInfo) => {
          seen.push(authInfo.clientId);
          return { id: "svc", kind: "oauth-client" };
        },
      }),
      session,
    );
    expect(await asOAuth.client.callTool(call)).toMatchObject({
      isError: true,
      structuredContent: { outcome: "denied" },
    });
    expect(seen).toStrictEqual(["mcp-tester"]);
    const readOnly = await connect(
      updateServer(undefined, {
        delegation: () => ({ scopes: ["post:read"] }),
      }),
      session,
    );
    expect(await readOnly.client.callTool(call)).toMatchObject({
      isError: true,
      structuredContent: { outcome: "denied" },
    });
  });

  it("refuses and hides a tool an agent actor's tools list does not name", async () => {
    const session = { authInfo: auth(["post:update"]) };
    const call = { name: "update_post", arguments: { id: "p1" } };
    const agent = (tools: readonly string[]) =>
      connect(
        updateServer(undefined, {
          actor: () => ({ id: "agent-7", kind: "agent", tools }),
        }),
        session,
      );
    const named = await agent(["update_post"]);
    expect((await named.client.callTool(call)).isError).not.toBe(true);
    const other = await agent(["search_knowledge"]);
    expect(await other.client.callTool(call)).toMatchObject({
      isError: true,
      structuredContent: {
        outcome: "denied",
        denials: [{ reason: "agent-tool-not-delegated" }],
      },
    });
    expect((await other.client.listTools()).tools).toStrictEqual([]);
  });

  it("gives an MCP token the same actor as subjectFromSupabase when set to oauth-client", () => {
    const viaMcp = subjectFromMcp(
      auth(["post:update"], { sub: "u1", roles: ["member"] }),
      { actorKind: "oauth-client" },
    );
    const viaSupabase = subjectFromSupabase({
      sub: "u1",
      role: "authenticated",
      client_id: "mcp-tester",
      scope: "post:update",
    });
    expect(viaMcp.actor).toStrictEqual(viaSupabase.actor);
    expect(viaMcp.delegation?.scopes).toStrictEqual(
      viaSupabase.delegation?.scopes,
    );
  });

  it("names the client from clients, for delegations that name it", () => {
    const subject = subjectFromMcp(auth([], { sub: "u1" }), {
      actorKind: "oauth-client",
      clients: { tester: "mcp-tester" },
    });
    expect(subject.actor).toStrictEqual({
      id: "mcp-tester",
      kind: "oauth-client",
      client: "tester",
    });
  });

  it("refuses a kind that is not a non-empty string", () => {
    expect(() =>
      createPermDock(policy, { subject: () => adminUser, actorKind: "" }),
    ).toThrow(TypeError);
    expect(
      subjectFromMcp(auth([], { sub: "u1" }), { actorKind: "" }).principal,
    ).toBeNull();
  });

  it("lets deniedText replace the refusal text and nothing else", async () => {
    const { server } = postServer({
      subject: () => memberUser,
      deniedText: ({ decision, permission }) =>
        `Nope: ${permission?.key ?? "?"} (${decision?.outcome ?? "none"})`,
    });
    const { client } = await connect(server, {
      authInfo: auth(["post:update"]),
    });
    const denied = await client.callTool({
      name: "update_post",
      arguments: { id: "p2" },
    });
    expect(denied.isError).toBe(true);
    expect(text(denied)).toBe("Nope: post.update (denied)");
    expect(denied.structuredContent).toMatchObject({
      outcome: "denied",
      permission: "post.update",
    });
  });

  it("keeps PermDock's text when deniedText throws", async () => {
    const { server } = postServer({
      subject: () => memberUser,
      deniedText: () => {
        throw new Error("hook broke");
      },
    });
    const { client } = await connect(server, {
      authInfo: auth(["post:update"]),
    });
    const denied = await client.callTool({
      name: "update_post",
      arguments: { id: "p2" },
    });
    expect(text(denied)).toBe("Denied: post.update on p2.");
  });

  it("merges context(authInfo) into subject.context and applies wrap", async () => {
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const seen: unknown[] = [];
    const guarded = createPermDock(policy, {
      subject: () => memberUser,
      context: (authInfo) => ({ client: authInfo.clientId ?? null }),
      wrap: (permdock) => {
        seen.push(permdock.subject.context);
        return permdock;
      },
    }).protectServer(server);
    guarded.registerTool(
      "list_posts",
      { permission: permissions.post.list },
      () => ({ content: [{ type: "text", text: "[]" }] }),
    );
    const { client } = await connect(server, { authInfo: auth(["post:list"]) });
    await client.callTool({ name: "list_posts", arguments: {} });
    expect(seen).toContainEqual({ client: "mcp-tester" });
  });
});

describe("permdock/mcp public tools, permission lists and rows", () => {
  const ids = z.object({ ids: z.array(z.string()) });
  const rowsOf = (args: { readonly ids: readonly string[] }) =>
    args.ids.flatMap((id) =>
      id === "p1" ? [ownPost] : id === "p2" ? [otherPost] : [],
    );

  function setServer(options: Parameters<typeof createPermDock>[1]) {
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const guarded = createPermDock(policy, options).protectServer(server);
    guarded.registerTool("health", { permission: null }, () => ({
      content: [{ type: "text", text: "ok" }],
    }));
    guarded.registerTool(
      "update_many",
      { permission: permissions.post.update, inputSchema: ids, rows: rowsOf },
      ({ ids: touched }) => ({
        content: [{ type: "text", text: `updated ${touched.join(",")}` }],
      }),
    );
    guarded.registerTool(
      "publish_or_update",
      {
        permission: [permissions.post.publish, permissions.post.update],
        anyOf: true,
        inputSchema: idInput,
        data: byId,
      },
      ({ id }) => ({ content: [{ type: "text", text: `changed ${id}` }] }),
    );
    guarded.registerTool(
      "publish_and_update",
      {
        permission: [permissions.post.publish, permissions.post.update],
        inputSchema: idInput,
        data: byId,
      },
      ({ id }) => ({ content: [{ type: "text", text: `changed ${id}` }] }),
    );
    return server;
  }

  it("lists and calls a public tool with no check", async () => {
    const { client } = await connect(
      setServer({ subject: () => null, requireAuthInfo: true }),
      { authInfo: undefined },
    );
    expect(await names(client)).toStrictEqual(["health"]);
    const result = await client.callTool({ name: "health", arguments: {} });
    expect(text(result)).toBe("ok");
  });

  it("throws for a tool without permission and for a public tool with a loader", () => {
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const guarded = createPermDock(policy, {
      subject: () => memberUser,
    }).protectServer(server);
    expect(() =>
      // @ts-expect-error -- a guarded tool needs a permission
      guarded.registerTool("bare", {}, () => ({ content: [] })),
    ).toThrow(/has no permission/u);
    expect(() =>
      guarded.registerTool(
        "loaded",
        // @ts-expect-error -- a public tool loads nothing
        { permission: null, data: () => ownPost },
        () => ({ content: [] }),
      ),
    ).toThrow(/is public/u);
    expect(() =>
      guarded.registerTool(
        "long",
        // @ts-expect-error -- longRunning takes no rows
        {
          permission: permissions.post.update,
          rows: () => [],
          longRunning: true,
        },
        () => ({ content: [] }),
      ),
    ).toThrow(/longRunning/u);
    expect(() =>
      guarded.registerTool("empty", { permission: [] }, () => ({
        content: [],
      })),
    ).toThrow(/empty permission list/u);
  });

  it("needs every row that rows loads", async () => {
    const scopes = auth(["post:update", "post:publish"]);
    const admin = await connect(setServer({ subject: () => adminUser }), {
      authInfo: scopes,
    });
    const granted = await admin.client.callTool({
      name: "update_many",
      arguments: { ids: ["p1", "p2"] },
    });
    expect(text(granted)).toBe("updated p1,p2");
    const none = await admin.client.callTool({
      name: "update_many",
      arguments: { ids: ["p404"] },
    });
    expect(none.isError).toBe(true);
    expect(text(none)).toContain("found no rows");

    const member = await connect(setServer({ subject: () => memberUser }), {
      authInfo: scopes,
    });
    const denied = await member.client.callTool({
      name: "update_many",
      arguments: { ids: ["p1", "p2"] },
    });
    expect(denied.isError).toBe(true);
    expect(denied.structuredContent).toMatchObject({
      permission: "post.update",
    });
  });

  it("refuses a call whose rows loader throws or answers no list", async () => {
    const server = new McpServer({ name: "posts", version: "1.0.0" });
    const guarded = createPermDock(policy, {
      subject: () => adminUser,
    }).protectServer(server);
    const update = permissions.post.update;
    guarded.registerTool(
      "throws",
      {
        permission: update,
        rows: () => {
          throw new Error("db down");
        },
      },
      () => ({ content: [{ type: "text", text: "ran" }] }),
    );
    guarded.registerTool(
      "not_a_list",
      // SAFETY: a loader that breaks its declared return type at runtime.
      { permission: update, rows: () => ({}) as unknown as readonly unknown[] },
      () => ({ content: [{ type: "text", text: "ran" }] }),
    );
    expect(() =>
      guarded.registerTool(
        "both",
        // @ts-expect-error -- data and rows are exclusive
        { permission: update, data: () => ownPost, rows: () => [] },
        () => ({ content: [] }),
      ),
    ).toThrow(/both data and rows/u);
    const { client } = await connect(server, {
      authInfo: auth(["post:update"]),
    });
    for (const name of ["throws", "not_a_list"]) {
      const result = await client.callTool({ name, arguments: {} });
      expect(result.isError).toBe(true);
      expect(text(result)).toContain("found no rows");
    }
  });

  it("grants anyOf on one permission and lists all-of only when every one is usable", async () => {
    const { client } = await connect(setServer({ subject: () => memberUser }), {
      authInfo: auth(["post:update"]),
    });
    expect(await names(client)).toStrictEqual([
      "health",
      "publish_or_update",
      "update_many",
    ]);
    const granted = await client.callTool({
      name: "publish_or_update",
      arguments: { id: "p1" },
    });
    expect(text(granted)).toBe("changed p1");
    const denied = await client.callTool({
      name: "publish_and_update",
      arguments: { id: "p1" },
    });
    expect(denied.isError).toBe(true);
  });
});

describe("permdock/mcp unscopedTokens", () => {
  const sessionToken = {
    token: "t",
    clientId: "",
    scopes: ["openid", "email"],
    extra: {},
  };

  it("refuses a token with none of the policy's scopes by default", async () => {
    const { server } = postServer({ subject: () => memberUser });
    const { client } = await connect(server, { authInfo: sessionToken });
    expect(await names(client)).toStrictEqual([]);
    const refused = await client.callTool({
      name: "update_post",
      arguments: { id: "p1" },
    });
    expect(refused.isError).toBe(true);
  });

  it("decides an unscoped token on the subject alone with 'subject'", async () => {
    const { server, guarded } = postServer({
      subject: () => memberUser,
      unscopedTokens: "subject",
    });
    const registered = guarded.registerTool(
      "read_post",
      { permission: permissions.post.read, inputSchema: idInput },
      () => ({ content: [{ type: "text", text: "read" }] }),
    );
    expect(
      await registered.scopeChallenge?.({
        request: {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "read_post" },
        },
        authInfo: sessionToken,
      }),
    ).toBeUndefined();
    const { client } = await connect(server, { authInfo: sessionToken });
    expect(await names(client)).toStrictEqual([
      "delete_post",
      "list_posts",
      "read_post",
      "update_post",
    ]);
    const granted = await client.callTool({
      name: "update_post",
      arguments: { id: "p1" },
    });
    expect(granted.isError).not.toBe(true);
    const denied = await client.callTool({
      name: "update_post",
      arguments: { id: "p2" },
    });
    expect(denied.isError).toBe(true);
  });

  it("leaves an unscoped client token to the policy's delegations", async () => {
    const { server } = postServer({
      subject: () => memberUser,
      unscopedTokens: "subject",
    });
    const { client } = await connect(server, {
      authInfo: auth(["openid", "email"]),
    });
    expect(await names(client)).toStrictEqual([]);
    const refused = await client.callTool({
      name: "update_post",
      arguments: { id: "p1" },
    });
    expect(refused.structuredContent).toMatchObject({
      denials: [{ role: null, reason: "no-delegation" }],
    });
  });

  it("still narrows a token that carries some of the policy's scopes", async () => {
    const { server } = postServer({
      subject: () => memberUser,
      unscopedTokens: "subject",
    });
    const { client } = await connect(server, {
      authInfo: auth(["openid", "post:list"]),
    });
    expect(await names(client)).toStrictEqual(["list_posts"]);
    const refused = await client.callTool({
      name: "update_post",
      arguments: { id: "p1" },
    });
    expect(refused.isError).toBe(true);
  });
});

describe("permdock/mcp and an id from another tenant", () => {
  // Modeled on supabase/mcp, whose project-scoped server let branch tools act
  // on a foreign branch_id: scope must hold on every mutating tool, not only
  // on list and create.
  const assets = {
    a1: { id: "a1", organization_id: "acme", customer_id: "c1" },
    a2: { id: "a2", organization_id: "globex", customer_id: "c9" },
  } as const;
  const admin = {
    id: "u1",
    tenant: "acme",
    roles: [],
    memberships: [
      { scope: "organization", id: "acme", roles: ["admin"], via: "staff" },
    ],
  };

  it("refuses a granted tool when the id argument loads another tenant's row", async () => {
    const server = new McpServer({ name: "assets", version: "1.0.0" });
    const ran: string[] = [];
    createPermDock(scoped.policy, { subject: () => admin })
      .protectServer(server)
      .registerTool(
        "delete_asset",
        {
          permission: scoped.permissions.asset.delete,
          inputSchema: idInput,
          data: ({ id }) => (id === "a1" ? assets.a1 : assets.a2),
        },
        ({ id }) => {
          ran.push(id);
          return { content: [{ type: "text", text: `deleted ${id}` }] };
        },
      );
    const { client } = await connect(server, {
      authInfo: auth(["asset:delete"]),
    });
    const own = await client.callTool({
      name: "delete_asset",
      arguments: { id: "a1" },
    });
    expect(own.isError).not.toBe(true);
    const foreign = await client.callTool({
      name: "delete_asset",
      arguments: { id: "a2" },
    });
    expect(foreign.isError).toBe(true);
    expect(foreign.structuredContent).toMatchObject({
      outcome: "denied",
      permission: "asset.delete",
    });
    expect(ran).toStrictEqual(["a1"]);
  });

  it("caches derived MCP scopes on the policy index across instances", () => {
    const first = createPermDock(scoped.policy, { subject: () => admin });
    const cached = scoped.policy.index.mcpScopes.get(scoped.policy);
    expect(cached).toBeDefined();
    expect(cached?.has("asset:delete")).toBe(true);
    const second = createPermDock(scoped.policy, { subject: () => admin });
    expect(scoped.policy.index.mcpScopes.get(scoped.policy)).toBe(cached);
    expect(first).not.toBe(second);
  });
});
