import type {
  CacheHint,
  Icon,
  McpServer,
  PromptCallback,
  ReadResourceCallback,
  ReadResourceTemplateCallback,
  RegisteredPrompt,
  RegisteredResource,
  RegisteredResourceTemplate,
  RegisteredTool,
  ResourceMetadata,
  ResourceTemplate,
  ScopeChallengeHandler,
  ServerContext,
  StandardSchemaWithJSON,
  ToolAnnotations,
  ToolCallback,
  Variables,
} from "@modelcontextprotocol/server";

import type { DeniedText } from "../agent/denied-text.ts";
import type { ApprovalStore } from "../approvals/types.ts";
import type { ClientNames } from "../core/clients.ts";
import type { ApprovalHint } from "../core/errors.ts";
import type { InstanceOptions } from "../core/instance-options.ts";
import type { Operation } from "../core/operations.ts";
import type { Permission } from "../core/permission-types.ts";
import type { RequestContext } from "../core/request-context.ts";
import type { Delegation, Principal } from "../core/subject.ts";
import type { PermDockWrap } from "../core/wrap.ts";
import type { OtelWrap } from "../otel/types.ts";

/**
 * The verified `AuthInfo` the MCP SDK's bearer auth puts on
 * `ctx.http.authInfo`.
 */
export type McpAuthInfo = {
  readonly token?: string;
  readonly clientId?: string;
  readonly scopes?: readonly string[];
  readonly expiresAt?: number;
  readonly resource?: URL;
  /**
   * Stamped by the SDK's bearer-auth helpers from their `resourceMetadataUrl`
   * option.
   */
  readonly resourceMetadataUrl?: string;
  readonly extra?: Readonly<Record<string, unknown>>;
};

/** Base principal `subjectFromMcp` returns. */
export type McpPrincipal = Principal & {
  readonly issuer?: string;
  readonly claims?: Readonly<Record<string, unknown>>;
};

type InputOf<TInput> = TInput extends StandardSchemaWithJSON
  ? StandardSchemaWithJSON.InferOutput<TInput>
  : undefined;

type Guard<TArgs extends readonly unknown[]> = {
  readonly permission: Permission;
  /** Loads the row to decide on; `null` or a throw denies. */
  readonly data?: (...args: TArgs) => unknown;
};

type ToolFields<
  TInput extends StandardSchemaWithJSON | undefined,
  TOutput extends StandardSchemaWithJSON | undefined,
> = {
  readonly title?: string;
  readonly description?: string;
  readonly inputSchema?: TInput;
  readonly outputSchema?: TOutput;
  readonly annotations?: ToolAnnotations;
  readonly icons?: Icon[];
  readonly scopeChallenge?: ScopeChallengeHandler;
  readonly oauthScopes?: readonly string[];
  readonly _meta?: Record<string, unknown>;
};

/**
 * A tool's check: one permission or a list (all-of, or any-of with `anyOf`),
 * over the row `data` loads or every row `rows` loads. `operation` in place of
 * `permission` checks an entry of the `operations` option. `permission: null`
 * makes the tool public: listed and called with no check.
 */
type ToolGuard<TArgs extends readonly unknown[]> =
  | {
      /**
       * An entry of the `operations` option: its permission is checked on the
       * row its `data` loads, the decision carries its name and meta, which an
       * approval policy matches on, and `openWorldHint` follows its `external`
       * effect.
       */
      readonly operation: Operation;
      readonly permission?: undefined;
      readonly anyOf?: undefined;
      /** Replaces the operation's `data`; `null` or a throw denies. */
      readonly data?: (...args: TArgs) => unknown;
      /** Loads every row the call touches, in place of the operation's `data`. */
      readonly rows?: (
        ...args: TArgs
      ) => readonly unknown[] | Promise<readonly unknown[]>;
      /** As on a `permission` tool; never with `rows`. */
      readonly longRunning?: boolean;
    }
  | {
      readonly operation?: undefined;
      readonly permission: Permission | readonly Permission[];
      /** One permission of the list is enough. */
      readonly anyOf?: boolean;
      /** Loads the row to decide on; `null` or a throw denies. */
      readonly data?: (...args: TArgs) => unknown;
      readonly rows?: undefined;
      /**
       * Decide again when the handler resolves, without consuming quota, and
       * return the refusal instead of the result unless the call is still
       * allowed. The re-check withholds the result; it cannot undo the work.
       * One permission and no `rows` only.
       */
      readonly longRunning?: boolean;
    }
  | {
      readonly operation?: undefined;
      readonly permission: Permission | readonly Permission[];
      readonly anyOf?: boolean;
      readonly data?: undefined;
      /**
       * Loads every row the call touches; each must be granted. No rows, a
       * non-array or a throw denies.
       */
      readonly rows: (
        ...args: TArgs
      ) => readonly unknown[] | Promise<readonly unknown[]>;
      readonly longRunning?: undefined;
    }
  | {
      readonly operation?: undefined;
      readonly permission: null;
      readonly anyOf?: undefined;
      readonly data?: undefined;
      readonly rows?: undefined;
      readonly longRunning?: undefined;
    };

export type McpToolConfig<
  TInput extends StandardSchemaWithJSON | undefined = undefined,
  TOutput extends StandardSchemaWithJSON | undefined = undefined,
> = ToolGuard<[args: InputOf<TInput>]> & ToolFields<TInput, TOutput>;

export type McpResourceConfig<TArgs extends readonly unknown[]> = Guard<TArgs> &
  ResourceMetadata & {
    readonly cacheHint?: CacheHint;
    readonly scopeChallenge?: ScopeChallengeHandler;
  };

/**
 * An MCP Apps view (`ui://`). Without `permission` it takes the permission of
 * the tool whose `_meta.ui.resourceUri` names it, and denies while no tool
 * does.
 */
export type McpUiResourceConfig = Omit<
  McpResourceConfig<[uri: URL]>,
  "permission"
> & { readonly permission?: Permission };

export type McpPromptConfig<
  TArgs extends StandardSchemaWithJSON | undefined = undefined,
> = Guard<[args: InputOf<TArgs>]> & {
  readonly title?: string;
  readonly description?: string;
  readonly argsSchema?: TArgs;
  readonly icons?: Icon[];
  readonly scopeChallenge?: ScopeChallengeHandler;
  readonly _meta?: Record<string, unknown>;
};

/**
 * One operation `call_operation` runs: the input schema and the handler a tool
 * registered for it would have.
 */
export type McpOperationTool<TInput = unknown> = {
  /**
   * Absent: the operation takes no input, and the handler receives `undefined`
   * whatever the caller sent.
   */
  readonly inputSchema?: StandardSchemaWithJSON<unknown, TInput>;
  readonly handler: (
    input: TInput,
    context: ServerContext,
  ) => ReturnType<ToolCallback>;
};

/** The three tools `registerOperationTools` adds, by name. */
export type McpOperationTools = Readonly<
  Record<
    "search_operations" | "describe_operation" | "call_operation",
    RegisteredTool
  >
>;

/** `McpServer` whose `register*` methods take a `permission` and decide first. */
export type GuardedMcpServer = Omit<
  McpServer,
  "registerTool" | "registerResource" | "registerPrompt"
> & {
  registerTool: <
    TInput extends StandardSchemaWithJSON | undefined = undefined,
    TOutput extends StandardSchemaWithJSON | undefined = undefined,
  >(
    name: string,
    config: McpToolConfig<TInput, TOutput>,
    handler: ToolCallback<TInput>,
  ) => RegisteredTool;
  registerResource: {
    (
      name: string,
      uri: `ui://${string}`,
      config: McpUiResourceConfig,
      read: ReadResourceCallback,
    ): RegisteredResource;
    (
      name: string,
      uri: string,
      config: McpResourceConfig<[uri: URL]>,
      read: ReadResourceCallback,
    ): RegisteredResource;
    (
      name: string,
      template: ResourceTemplate,
      config: McpResourceConfig<[uri: URL, variables: Variables]>,
      read: ReadResourceTemplateCallback,
    ): RegisteredResourceTemplate;
  };
  registerPrompt: <
    TArgs extends StandardSchemaWithJSON | undefined = undefined,
  >(
    name: string,
    config: McpPromptConfig<TArgs>,
    handler: PromptCallback<TArgs>,
  ) => RegisteredPrompt;
  /**
   * Adds `search_operations`, `describe_operation` and `call_operation` for the
   * operations in `tools`, each a key of the `operations` option. The first two
   * answer only the operations `tools/list` would show the caller;
   * `call_operation` validates `input` against `inputSchema` and runs the
   * handler behind the check a tool registered with `operation` gets.
   */
  registerOperationTools: <TInputs>(tools: {
    readonly [K in keyof TInputs]: McpOperationTool<TInputs[K]>;
  }) => McpOperationTools;
};

/** A tool config when the tool's own procedure decides: no loader, no re-check. */
export type McpProcedureToolConfig<
  TInput extends StandardSchemaWithJSON | undefined = undefined,
  TOutput extends StandardSchemaWithJSON | undefined = undefined,
> = ToolFields<TInput, TOutput> & {
  /** Overrides `permissionFor(name)`; `null` makes the tool public. */
  readonly permission?: Permission | readonly Permission[] | null;
};

/**
 * `GuardedMcpServer` whose tools are listed and annotated by permission but
 * decided by the procedure they call.
 */
export type ProcedureMcpServer = Omit<
  GuardedMcpServer,
  "registerTool" | "registerOperationTools"
> & {
  registerTool: <
    TInput extends StandardSchemaWithJSON | undefined = undefined,
    TOutput extends StandardSchemaWithJSON | undefined = undefined,
  >(
    name: string,
    config: McpProcedureToolConfig<TInput, TOutput>,
    handler: ToolCallback<TInput>,
  ) => RegisteredTool;
};

/**
 * Tools whose handler calls a procedure that already runs `protect`, such as an
 * oRPC procedure through `call()`. `tools/list` and annotations use the
 * permission; the call itself is not guarded, so each call decides once.
 */
export type McpProcedureEnforcement = {
  readonly enforce: "procedure";
  /**
   * The permission of the tool `name`; `permissionOf(procedure)` from
   * `permdock/orpc` reads it. A list lists the tool when one of its permissions
   * is usable, `null` makes it public, and `undefined` throws at registration.
   */
  readonly permissionFor: (
    name: string,
  ) => Permission | readonly Permission[] | null | undefined;
  readonly oauthScopesFor?: (name: string) => readonly string[] | undefined;
};

/** What an `onError` sink receives next to the thrown error. */
export type McpErrorContext = {
  /** The key of the permission being checked. */
  readonly permission: string | null;
  /** The tool, resource or prompt name. */
  readonly name: string;
  /**
   * The tenant the `tenant` option resolves for the call, or `null` when it
   * resolves none or throws.
   */
  readonly tenant: string | null;
};

/**
 * Receives an error a check threw: a loader, `decide`, an approval input or a
 * subject a list cannot build. The call still refuses; a sink that throws is
 * ignored. A `BetterSupabaseOnError` from `permdock/better-supabase` fits.
 */
export type McpOnError = (error: unknown, context: McpErrorContext) => void;

/**
 * A named set of tools a connection may use, an admin's attenuation of the
 * caller's own grants (Business Central's MCP configuration is the model). A
 * tool outside it is hidden from `tools/list` and denied `not-in-configuration`
 * before any permission is decided; a tool inside it still needs the caller's
 * grant, so a configuration never widens access.
 */
export type McpConfiguration = {
  /** The configuration's name, carried on the denial's `detail`. */
  readonly name: string;
  /**
   * The tool names the connection may use: the names of registered tools and,
   * for `call_operation`, the keys of the `operations` option.
   */
  readonly tools: readonly string[];
  /**
   * `true` lets the connection use a listed tool whose permission is not
   * read-only (`meta.readOnly`, else the `read`, `list` and `lookup` actions).
   * Without it a listed write is denied `not-in-configuration`, the master
   * switch for edit tools.
   */
  readonly editTools?: boolean;
};

export type McpPermDockOptions<TUser = unknown> = InstanceOptions & {
  /**
   * Receives the verified auth info, or `{}` on a transport without one
   * (stdio).
   */
  readonly subject: (authInfo: McpAuthInfo) => TUser | Promise<TUser>;
  /**
   * The `kind` of the actor built from `authInfo.clientId`; `'mcp-client'` when
   * absent. `'oauth-client'` decides the token under the kind
   * `subjectFromSupabase`, `subjectFromJwt` and `permdock/a2a` give an OAuth
   * client, so one policy delegation covers the token on every surface.
   */
  readonly actorKind?: string;
  /**
   * Replaces the actor built from `authInfo.clientId`, `actorKind` and
   * `clients`. Read it from the verified `authInfo`, never from tool
   * arguments.
   */
  readonly actor?: (authInfo: McpAuthInfo) => unknown;
  /**
   * Replaces the delegation read from `authInfo.scopes` and
   * `authInfo.extra.authorization_details`.
   */
  readonly delegation?: (
    authInfo: McpAuthInfo,
  ) => Delegation | undefined | Promise<Delegation | undefined>;
  /**
   * The configuration that limits this connection, read from the verified
   * `authInfo` (an OAuth client id, an `extra` claim), never from tool
   * arguments. `undefined` applies none. A function that throws, or answers
   * anything but `undefined` or a `McpConfiguration`, denies every guarded
   * tool. It applies to guarded tools only, not to `enforce: 'procedure'`.
   */
  readonly configuration?: (
    authInfo: McpAuthInfo,
  ) => McpConfiguration | undefined | Promise<McpConfiguration | undefined>;
  /**
   * Names for OAuth client ids (`ClientNames`): the actor gets `client` set to
   * the name of `authInfo.clientId`, which a policy delegation matches with
   * `to: { kind, client }`.
   */
  readonly clients?: ClientNames;
  readonly tenant?:
    | string
    | ((
        authInfo: McpAuthInfo,
      ) => string | undefined | Promise<string | undefined>);
  /** Deny every call and list nothing when the transport carries no auth info. */
  readonly requireAuthInfo?: boolean;
  /**
   * A token carrying none of the policy's OAuth scopes and no
   * `authorization_details`, such as a Supabase or Clerk session token.
   * `'deny'` (the default) refuses it every guarded tool. `'subject'` decides
   * it on the subject alone: no scope check and no delegation. A token with any
   * of the policy's scopes is still narrowed by them.
   */
  readonly unscopedTokens?: "deny" | "subject";
  /**
   * This server's RFC 8707 resource identifier. A token whose
   * `authInfo.resource` is absent or different is refused with
   * `invalid_token`.
   */
  readonly resource?: string | URL;
  /**
   * Where a human approves. With `at` set, `approval-required` answers a client
   * that supports URL elicitation with an `input_required` result.
   */
  readonly approval?: ApprovalHint;
  /**
   * Where the user re-authenticates; `acr_values` and `max_age` are appended to
   * `at`.
   */
  readonly stepUp?: { readonly at: string };
  /**
   * Seals the approval token into `requestState`. Pass the codec from the SDK's
   * `createRequestStateCodec` when the server verifies request state.
   */
  readonly requestState?: {
    readonly mint: (token: string, context?: never) => Promise<string>;
  };
  readonly store?: ApprovalStore;
  /**
   * The operations a tool config may name with `operation` and the discovery
   * tools list: the map `defineOperations` returns.
   */
  readonly operations?: Readonly<Record<string, Operation>>;
  /** `(permdock) => withOtel(permdock, options)` from `permdock/otel`. */
  readonly otel?: OtelWrap;
  /**
   * Wraps each instance after `otel`; build it with `wrapPermDock` to cover
   * derived instances.
   */
  readonly wrap?: PermDockWrap;
  /**
   * Request values merged into `subject.context`, under `policy.context`. Read
   * them from the verified `authInfo`, never from tool arguments.
   */
  readonly context?: (
    authInfo: McpAuthInfo,
  ) => RequestContext | undefined | Promise<RequestContext | undefined>;
  /**
   * Replaces the text of a refusal. `isError`, `structuredContent` and the
   * approval shape stay as PermDock built them.
   */
  readonly deniedText?: DeniedText;
};

export type McpPermDock = {
  /**
   * Call before registering anything: later `register*` calls must carry a
   * `permission`.
   */
  readonly protectServer: {
    (server: McpServer, onError?: McpOnError): GuardedMcpServer;
    (
      server: McpServer,
      options: McpProcedureEnforcement,
      onError?: McpOnError,
    ): ProcedureMcpServer;
  };
};
