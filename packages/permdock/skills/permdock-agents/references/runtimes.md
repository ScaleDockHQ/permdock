# Agent runtimes

Every agent adapter exports `createPermDock` from `permdock/<runtime>` and takes `subject`, `actor`, `delegation`, `tenant`, `operations`, `models`, `store`, `unmapped`, `context`, `otel`, `wrap` and `deniedText`. `ai-sdk`, `openai`, `claude-agent` and `eve` build on the `permdock/agent` contract, so each also returns `decideOperation`, `allowedOperations`, `operationCatalog`, `forInstance`, `decideModel`, `permittedModels`, `filterResults` and `gatewayOptions`, and takes `fingerprint` ([operations-automations-chat.md](operations-automations-chat.md)). An approval token covers the operation name, so an approval for one tool never resumes another tool on the same permission. `operations` is the map `defineOperations(permissions, …)` returns, one permission per tool name. `unmapped: 'allow'` leaves a tool `operations` does not name to the runtime; the default denies it. Instance actions load the row through `data`; tool input arrives as `unknown`, so parse it before loading. The current adapter page is `https://permdock.com/docs/adapters/<name>`.

## AI SDK — `permdock/ai-sdk`

```ts
import { defineOperations } from "permdock";
import { createPermDock } from "permdock/ai-sdk";
import { z } from "zod";

const PostArgs = z.object({ id: z.string() });

export const { toolApproval, capabilityMiddleware, needsApproval } =
  createPermDock(policy, {
    subject: ({ runtimeContext }) => runtimeContext.user,
    actor: ({ runtimeContext }) => ({
      id: runtimeContext.agentId,
      kind: "ai-sdk",
    }),
    delegation: () => ({ scopes: [permissions.post.delete.scope] }),
    operations: defineOperations(permissions, {
      delete_post: {
        permission: permissions.post.delete,
        data: (args) => loadPost(PostArgs.parse(args).id),
      },
    }),
  });
```

Pass `toolApproval` into `generateText` / `ToolLoopAgent`. Wrap the model with `wrapLanguageModel({ model, middleware: capabilityMiddleware({ user }) })` per caller. `WorkflowAgent` takes `toolApproval` too, on the agent or per `generate()` / `stream()` call; `@ai-sdk/workflow` 2.0.143 asks `toolApproval` twice on resume, so a single-use approval denies the second answer and the approved call never runs. Either pass `permdockStep` in `runtimeContext` (`runtimeContext: { user, permdockStep: runId + ":" + turn }`), or set `needsApproval: true` on each tool that can need approval. `permdockStep` must name one `generate()` call: unique to it and the same when the runner replays it. Never pass a fixed id, because the same id resumes the same approved call again. Give the adapter a shared `steps` store (`StepStore`) when the workflow resumes in another process; a second `generate()` with the same messages under another id, or none, stays denied. Without `toolApproval`, set `needsApproval: needsApproval(permissions.post.delete)` on the tool; it decides a permission bound to one tool and denies a permission bound to several. `denied` maps to `'denied'`, `approval-required` to `'user-approval'`, and `'not-applicable'` is never returned ([AI SDK adapter](https://permdock.com/docs/adapters/ai-sdk)). Tools without a permission are hidden and denied unless `unmapped: 'allow'`; to combine PermDock with the app's own confirmation, pass `composeToolApproval(appApproval)` as `toolApproval` instead of wrapping the adapter: the app's function is asked only for calls PermDock grants, and its answer passes through (`undefined` stays not applicable; an unreadable answer denies).

For an agent with many operations, pass `operationTools` (one AI SDK tool per operation key, each with an `execute` and a Standard Schema `inputSchema`) and spread `operationTools(context)` into `tools`. The model then sees `search_operations`, `describe_operation` and `call_operation` in place of one tool per operation. Search and describe answer only what the subject may use, and `toolApproval` decides a `call_operation` call as the operation it names. Never write your own `call_operation` that runs a handler without `toolApproval`.

To let the user fix a denial in the loop, pass `stepUp: { at: "https://app.example.com/reauth" }` (`at` optional). An `insufficient-user-authentication` denial, or one that activating a role the user is `eligible` for would grant, then becomes `{ type: 'user-approval', reason, stepUp }`. `stepUp` is `{ kind: 'authentication', acrValues, maxAge }` or `{ kind: 'activation', role, scope, id }`. For an activation, call `activate(permdock, { role, scope, id, reason })` and write `decision.elevation`. The SDK's re-check decides again and runs the tool only when `granted`. Never build a `withStepUp` wrapper. A step-up status has no `token`, so narrow with `'token' in status` before reading it.

## Claude Agent SDK — `permdock/claude-agent`

```ts
import { defineOperations } from "permdock";
import { createPermDock } from "permdock/claude-agent";

export const { canUseTool, permissionRequestHook } = createPermDock(policy, {
  subject: () => user,
  actor: () => ({ id: "claude", kind: "claude-agent" }),
  delegation: () => ({ scopes: [permissions.post.delete.scope] }),
  operations: defineOperations(permissions, {
    delete_post: {
      permission: permissions.post.delete,
      data: (args) => loadPost(args),
    },
  }),
});
```

`canUseTool` returns `{ behavior: 'allow', updatedInput }` or `{ behavior: 'deny', message }`; approval-required is a deny whose message carries the pending token. Pass a `store`: once a reviewer approves, the retried call is allowed exactly once. `mcp__` tools are trusted only from `mcpSources` (default `['sdk']`). Pass `permissionRequestHook` under `hooks.PermissionRequest` ([Claude Agent adapter](https://permdock.com/docs/adapters/claude-agent)).

## Eve — `permdock/eve`

```ts
import { defineOperations } from "permdock";
import { createPermDock } from "permdock/eve";

export const { approval, approvalFor, getPermDock } = createPermDock(policy, {
  delegation: () => ({ scopes: [permissions.post.delete.scope] }),
  operations: defineOperations(permissions, {
    delete_post: {
      permission: permissions.post.delete,
      data: (args) => loadPost(args),
    },
  }),
});
```

Needs eve 1.2.0 or later. Pass `approval` as the tool's `approval`. The default principal is the turn's caller, `session.auth.current` (the initiator only when the turn has none), and the default actor is `eve:app`. `approval.request(ctx)` maps granted to Eve's `not-applicable` (continue), approval-required to `user-approval`, denied to `{ type: 'denied', reason }`; Eve's re-check of a call nobody approved is denied. `approval.response(ctx)` takes eve's `approve` or `deny` decision and maps the responder through the same `subject`. `subscriptionFor(permission, { data?, onEvent })` returns `{ onSubscribe, onEvent }` for a channel's `experimental.subscriptions` (eve 1.6.0): it denies `eve__subscribe` without the grant and drops later deliveries once the grant is gone. Use a durable `store` when replicas share sessions ([Eve adapter](https://permdock.com/docs/adapters/eve)). With PermDock Cloud, pass `policies: hostedPolicies(cloud().policies)` and give `cloud()` a `verifier` for the environment JWK Set; hosted grants apply only to `hostable` permissions, so mark the ones the dashboard may extend.

## OpenAI Agents SDK — `permdock/openai`

```ts
import { defineOperations } from "permdock";
import { createPermDock } from "permdock/openai";

export const { needsApproval, guardTools, resolveInterruptions, getPermDock } =
  createPermDock(policy, {
    subject: (ctx) => ctx.user,
    actor: (ctx) => ({ id: ctx.agentId, kind: "openai" }),
    delegation: (ctx) => ({ scopes: ctx.scopes }),
    operations: defineOperations(permissions, {
      delete_post: {
        permission: permissions.post.delete,
        data: (args) => loadPost(args),
      },
    }),
  });
```

`needsApproval(permission)` is the tool's `needsApproval`; it reads `runContext.context` and is true unless granted. `guardTools` drops tools with no grant. `resolveInterruptions(state, interruptions, { context })` approves or rejects each pause and returns the still-pending `ApprovalRequest`s. On resume, rebuild the context from the session and use `RunState.fromStringWithContext` ([OpenAI adapter](https://permdock.com/docs/adapters/openai)).

## MCP — `permdock/mcp`

```ts
import { createPermDock } from "permdock/mcp";

export const { protectServer } = createPermDock(policy, {
  subject: (authInfo) => userFrom(authInfo), // or subjectFromMcp
  requireAuthInfo: true, // HTTP behind bearer auth
  store,
});

const server = protectServer(
  new McpServer({ name: "posts", version: "1.0.0" }),
);
server.registerTool(
  "delete_post",
  {
    permission: permissions.post.delete,
    inputSchema: z.object({ id: z.string() }),
    data: ({ id }) => loadPost(id),
  },
  handler,
);
```

`actor.kind` is `'mcp-client'` unless `actorKind` sets another (`'oauth-client'` makes the token the same actor kind `permdock/supabase` and `permdock/jwt` give it, so one delegation covers both), and `delegation` comes from the token's scopes and `authorization_details`. Every `registerTool` / `registerResource` / `registerPrompt` needs a `permission`, except an MCP Apps `ui://` view: it takes the permission of the tool whose `_meta.ui.resourceUri` names it, and a view no tool links is refused. Never give a view a looser permission than its tool. `permission: null` makes a tool public (listed and called with no check); never leave `permission` out to mean public, it throws. A tool may take a permission list (all-of, or `anyOf: true`) and `rows(args)` to check every row a batch touches. Lists are filtered per caller. A missing scope is an `insufficient_scope` step-up (HTTP `403`) naming only the scope the call needs. When the authorization server issues coarse scopes (`mcp:read`), declare them in `definePolicy({ oauthScopes })` instead of expanding scopes yourself: they are expanded into the delegation and named in challenges. Set `resource` to the server's URL so tokens for another audience are refused. A session token with none of the policy's scopes (Supabase, Clerk) reaches nothing by default; `unscopedTokens: 'subject'` decides it on the subject, and a token with a `clientId` then needs a policy delegation to its actor kind. Denied calls return `isError: true` with Decision `structuredContent`. `approval-required` parks the call in `store` and returns `isError: true` with the token, or an `input_required` URL request when `approval.at` is set and the client declares URL elicitation; the retried call runs once after approval (token optional under `_meta["dev.permdock/approval"]`, never from tool arguments) ([MCP adapter](https://permdock.com/docs/adapters/mcp)).

Pass `operations` (the `defineOperations` map) to `createPermDock` and register a tool with `{ operation: operations.send_invoice, inputSchema }` in place of `permission`. The call is then decided with the operation's name and meta, so an approval policy that matches `risk`, `effects` or `tags` applies to it, and `openWorldHint` follows the `external` effect. A tool registered with `permission` carries no meta: such a policy never matches it. `protectServer(server).registerOperationTools({ send_invoice: { inputSchema, handler } })` adds `search_operations`, `describe_operation` and `call_operation`; `call_operation` validates `input` and runs behind the same guard as a direct tool.

An MCP server that is not an SDK `McpServer` cannot be wrapped: narrow the tool's `meta` with `isPermission`, filter its tool list with `permdock.mayUse(permission)`, and decide each call with `permdock.decide(permission, args)` in its `authorize` hook. `mayUse` is a listing hint, never a decision.

When a tool's handler calls an oRPC procedure that runs `protect`, use `protectServer(server, { enforce: 'procedure', permissionFor: (name) => permissionOf(procedures.get(name)) })` with `permissionOf` from `permdock/orpc`. `tools/list` and annotations follow the permission; the call is not guarded, so each call decides once, in the procedure. `data`, `rows`, `anyOf` and `longRunning` throw in this mode, and the mode covers the whole server. When the same operations are REST routes, declare each permission once with `operationPermissions({ 'GET /customers/{id}': { permission, operationId } })` from `permdock/openapi` and pass `permissionFor: operations.forOperation`; the HTTP gate reads `operations.forRequest(method, path)` from the same object. When two operations share a permission but need different coarse scopes (reading an export with `mcp:read`, creating one with `mcp:write`), list the permission under both in `oauthScopes`, then narrow each operation with `oauthScopes: ['mcp:read']` on its entry (or on the tool config): pass `oauthScopesFor: operations.oauthScopesForOperation` to `protectServer`, and `operations` to `permdock/server` (or `protect`'s `oauthScopes`) for the REST routes, which then answer `insufficient_scope` naming that scope. A route that checks no permission but should still require a scope (a chat endpoint, setting the active organization) uses `protect(null, undefined, { oauthScopes: ['api:chat'] })` or an operation entry with only `oauthScopes`; never write an app-side rule that maps HTTP methods to scopes.

## A2A — `permdock/a2a`

```ts
import { createPermDock } from "permdock/a2a";

export const { agentCard, extendedAgentCard, protectSkill } = createPermDock(
  policy,
  {
    subject: (auth) => userFrom(auth),
    card: {
      name: "Posts agent",
      url: "https://agent.example.com/a2a",
      version: "1.0.0",
    },
    securitySchemes: { oauth: { type: "oauth2" } },
    skills: {
      summarise: { permission: permissions.post.read },
      publish: {
        permission: permissions.post.publish,
        data: (task) => loadPost(task.postId),
      },
    },
  },
);

app.get("/.well-known/agent-card.json", (c) => c.json(agentCard()));
app.get("/a2a/extended-card", (c) => c.json(extendedAgentCard(c.get("auth"))));
app.post(
  "/a2a/tasks",
  protectSkill((task) => task.skillId),
  handleTask,
);
```

Identity comes from transport auth, never the task body. `actor.kind` is `'a2a'`, with `delegation` from the caller's token. Each skill's `securityRequirements` name the permission's `scope`. The public card is never filtered; `extendedAgentCard(auth)` keeps only skills the caller has a grant for. An instance-level skill without `data` throws at startup ([A2A adapter](https://permdock.com/docs/adapters/a2a)).

## WebMCP — `permdock/webmcp`

Client entry. No factory. Register snapshot-allowed tools on `document.modelContext`:

```ts
import { approvalHeaders, usePermDock } from "permdock/react";
import { registerTools } from "permdock/webmcp";

const permdock = usePermDock();
const controller = new AbortController();
registerTools(document.modelContext, permissions.post, {
  permdock,
  signal: controller.signal,
  handlers: {
    update: async ({ input, token }) =>
      api.posts.update(input, { headers: approvalHeaders(token) }),
  },
});
```

Never import a policy into this entry. A missing `document.modelContext` is a no-op. Tools re-register when the snapshot changes. The client check is a filter: the server adapter behind `api.posts` makes the decision. `onApprovalRequired` opens the page's own confirmation dialog ([WebMCP adapter](https://permdock.com/docs/adapters/webmcp)).

## Web Bot Auth on HTTP adapters

```ts
import {
  createPermDock,
  discoverViaSignatureAgent,
  webBotAuthVerifier,
} from "permdock/hono";

const keys = discoverViaSignatureAgent({ allow: ["agents.example.com"] });

export const { middleware, protect } = createPermDock(policy, {
  subject: (c) => c.get("user"),
  webBotAuth: webBotAuthVerifier({ verify: true, keys }),
});
```

A verified RFC 9421 signer becomes the actor with `kind: 'web-bot-auth'`, the directory URL its key was read from as `id`, and its `keyid`; `delegation` comes from a bearer token on the same request, otherwise it is empty. A failed signature throws `InvalidSignatureError`, never an anonymous actor ([Web Bot Auth](https://permdock.com/docs/standards/web-bot-auth)). To sign your own outbound calls, pass `webBotAuthSigner({ key, agent }).fetch` from `permdock/server` where an option takes a `fetch`, and serve its `jwks` at `agent`. It returns a redirect response instead of following it; call it again with the new URL.

## Terminal — `permdock/terminal`

```ts
import { createPermDock } from "permdock/terminal";

export const { getPermDock, protect, filterCommands, format, exitCode } =
  createPermDock(policy, {
    subject: async ({ token }) => {
      const jwt = await token(["env", "keychain", "ci-oidc", "device"]);
      return jwt ? subjectFromJwt(jwt, { issuer, audience: "acme-cli" }) : null;
    },
  });
```

For the app's own CLI; not the `permdock` binary. Never accept `--user` or `--actor` as identity. In CI, verify the job token with `subjectFromCiOidc(jwt, { provider: 'github', audience })` from `permdock/jwt`, which returns a `workload` principal, never a user. A `destructive` permission asks for the resource id to be typed, and exits `64` without a terminal unless `--yes` is passed; `--yes` never approves an `approval-required` call. `--dry-run` decides and exits with the outcome's code without running the action ([terminal adapter](https://permdock.com/docs/adapters/terminal)).
