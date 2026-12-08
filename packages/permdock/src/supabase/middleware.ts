import type { Middleware } from "@supabase/middleware";

import { defineMiddleware } from "@supabase/middleware";

export type { FetchHandler } from "@supabase/middleware";
export type {
  TenantFromPathOptions,
  TenantSlugResolver,
} from "../server/tenant-from-path.ts";

import type { Credential } from "../core/credential.ts";
import type { InstanceOptions } from "../core/instance-options.ts";
import type { PermDock } from "../core/permdock.ts";
import type { Permission, PermissionTree } from "../core/permission-types.ts";
import type { Policy, PolicyVocabulary } from "../core/policy-types.ts";
import type { Principal, Subject } from "../core/subject.ts";
import type { ServerAdapterServices } from "../server/bind.ts";
import type { RequestContext } from "../server/create.ts";
import type { OpenApiHooks } from "../server/server-types.ts";
import type { TenantFromPathOptions } from "../server/tenant-from-path.ts";
import type { SupabaseRpcCaller } from "./postgrest.ts";

import { withApp } from "../core/app.ts";
import { compact } from "../core/compact.ts";
import { credentialSubject } from "../core/credential.ts";
import { instanceOptions } from "../core/instance-options.ts";
import { composeWraps } from "../core/wrap.ts";
import { attached } from "../server/bind.ts";
import { createPermDock as createServerPermDock } from "../server/create.ts";
import { methodNotAllowed } from "../server/problem.ts";
import { tenantFromPath as tenantFromRequestPath } from "../server/tenant-from-path.ts";
import { SUPABASE_OPTIONS, supabaseOptionsOf } from "./definition-options.ts";
import { subjectFromSupabase } from "./subject.ts";

// Restates `JWTClaims` from `@supabase/server` (pinned in
// tests/supabase/official-types.test.ts), which this entry does not
// depend on. supabase/server#212 asks for the claims Supabase Auth issues and a
// type parameter; import the upstream type once it has both and a package this
// entry depends on exports it.
/**
 * The verified Supabase Auth access-token payload as `@supabase/server`
 * contributes it under `ctx.jwtClaims`. Structural, so the `JWTClaims`
 * interface from `@supabase/server` satisfies it without an import.
 */
export type SupabaseJwtClaims = {
  readonly sub: string;
  readonly iss?: string;
  readonly aud?: string | readonly string[];
  readonly exp?: number;
  readonly iat?: number;
  readonly role?: string;
  readonly email?: string;
  readonly app_metadata?: Readonly<Record<string, unknown>>;
  readonly user_metadata?: Readonly<Record<string, unknown>>;
  readonly [claim: string]: unknown;
};

/**
 * What `withPermDock` requires upstream: a `jwtClaims` contribution. Supabase's
 * `withClaims`, `withRequiredClaims` and `withSupabase` all provide it; `null`
 * is the anonymous caller (no bearer token or an `sb_*` API key), unless
 * `secretKeys` names the secret key `withSupabase` matched.
 */
export type SupabaseMiddlewareContext = {
  readonly jwtClaims: SupabaseJwtClaims | null;
};

/**
 * A Supabase secret key that acts as a tenant service principal. `id` is the
 * principal id, `roles` are held in `tenant` only, and `permissions` caps what
 * the key may do, as a `service` credential does.
 */
export type SupabaseSecretKey = {
  readonly id: string;
  readonly tenant: string;
  readonly roles: readonly string[];
  readonly permissions: readonly Permission[];
};

export type SupabaseMiddlewarePermDockOptions<TUser = unknown> =
  InstanceOptions &
    ServerAdapterServices & {
      /**
       * Named secret keys (`SUPABASE_SECRET_KEYS`) that act as service
       * principals when `withSupabase` matched one (`authMode: 'secret'` with
       * that `authKeyName`). Any other key, an unnamed `secret` and every
       * `publishable` key stay anonymous.
       */
      readonly secretKeys?: Readonly<Record<string, SupabaseSecretKey>>;
      readonly subject: (
        ctx: SupabaseMiddlewareContext,
        request: Request,
      ) => TUser | Subject | null | Promise<TUser | Subject | null>;
      readonly tenant?:
        | string
        | ((
            ctx: SupabaseMiddlewareContext,
            request: Request,
          ) => string | undefined | Promise<string | undefined>);
      /**
       * Request values merged into `subject.context`, under `policy.context`.
       * Only values the server derived belong here, never client input.
       */
      readonly context?: (
        ctx: SupabaseMiddlewareContext,
        request: Request,
      ) => RequestContext | undefined | Promise<RequestContext | undefined>;
    };

export type WithPermDockConfig = {
  /**
   * Run `protect` before the handler; a denial short-circuits with Problem
   * Details.
   */
  readonly protect?: Permission;
  /**
   * The OAuth scopes that reach the handler: a delegated token holding none of
   * them is refused with `insufficient_scope`. Without `protect`, the handler
   * needs a signed-in principal and checks no permission.
   */
  readonly oauthScopes?: readonly string[];
  /** Load the row `protect` decides on; `null` or `undefined` yields 404. */
  readonly data?: (ctx: SupabaseMiddlewareContext, request: Request) => unknown;
  /**
   * `true` when `data` returns a row the server loaded; anything else is
   * validated before the check.
   */
  readonly trusted?: boolean;
};

/**
 * A terminal pipeline handler. Generic over the accumulated context so
 * `pipeline([withClaims()], permdockHandler())` infers without a wrapping
 * lambda; the constraint still requires an upstream `jwtClaims` contribution.
 */
export type SupabaseMiddlewareHandler = <Ctx extends SupabaseMiddlewareContext>(
  request: Request,
  ctx: Ctx,
) => Promise<Response>;

export type SupabaseMiddlewarePermDock<
  V extends PolicyVocabulary = PolicyVocabulary,
> = {
  readonly withPermDock: Middleware<
    "permdock",
    WithPermDockConfig | undefined,
    SupabaseMiddlewareContext,
    PermDock<V>
  >;
  readonly permdockHandler: () => SupabaseMiddlewareHandler;
  readonly openapi: OpenApiHooks;
};

/**
 * The `tenant` option for a tenant in the URL path, as `permdock/server`'s
 * `tenantFromPath`: the id `resolve` answers is the active tenant only when the
 * subject holds a live membership there; otherwise the instance has no tenant.
 */
export function tenantFromPath(
  options: TenantFromPathOptions,
): (
  ctx: SupabaseMiddlewareContext,
  request: Request,
) => Promise<string | undefined> {
  const fromRequest = tenantFromRequestPath(options);
  return (_ctx, request) => fromRequest(request);
}

const SECRET_KEY_NAME = /^[A-Za-z0-9_-]+$/u;

function secretKeySubjects(
  keys: Readonly<Record<string, SupabaseSecretKey>> | undefined,
  permissions: PermissionTree,
): ReadonlyMap<string, Subject> {
  const subjects = new Map<string, Subject>();
  for (const [name, key] of Object.entries(keys ?? {})) {
    if (!SECRET_KEY_NAME.test(name)) {
      throw new Error(
        `PermDock: secretKeys name '${name}' must be a key name from SUPABASE_SECRET_KEYS, not a pattern`,
      );
    }
    if (key.id === "" || key.tenant === "") {
      throw new Error(
        `PermDock: secretKeys.${name} needs a non-empty id and tenant`,
      );
    }
    const credential: Credential = {
      v: 1,
      id: `supabase-secret:${name}`,
      kind: "service",
      principal: key.id,
      tenant: key.tenant,
      roles: [...key.roles],
      permissions: key.permissions.map((permission) => ({
        permission: permission.key,
      })),
      createdBy: key.id,
      // Declared in code: the key has no creation record.
      createdAt: "1970-01-01T00:00:00.000Z",
      name,
    };
    subjects.set(name, credentialSubject(credential, { permissions }));
  }
  return subjects;
}

function readString(ctx: object, key: string): string | undefined {
  const value: unknown = Reflect.get(ctx, key);
  return typeof value === "string" ? value : undefined;
}

/**
 * `authMode` and `authKeyName` are optional upstream contributions (only
 * `withSupabase` makes them), so they are read here instead of being part of
 * the entry's declared prerequisites. Declare them as optional prerequisites
 * and drop `Reflect.get` once `@supabase/middleware` supports them
 * (supabase/middleware#64).
 */
function secretKeySubject(
  subjects: ReadonlyMap<string, Subject>,
  ctx: SupabaseMiddlewareContext,
): Subject | undefined {
  if (
    subjects.size === 0 ||
    ctx.jwtClaims !== null ||
    readString(ctx, "authMode") !== "secret"
  ) {
    return undefined;
  }
  const name = readString(ctx, "authKeyName");
  return name === undefined ? undefined : subjects.get(name);
}

function isRpcCaller(value: unknown): value is SupabaseRpcCaller {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof Reflect.get(value, "schema") === "function"
  );
}

/**
 * A `definePermDock` result that reads memberships through a backend client:
 * `permdock/supabase`'s, or `permdock/better-supabase`'s with its `subject`
 * options. Structural, so this entry never imports the adapter.
 */
export type SupabaseMiddlewareDefinition<
  TUser = unknown,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
  TClient extends object = object,
> = Policy<TUser, TPrincipal, V> & {
  readonly client: () => Promise<TClient>;
  readonly forClient: (client: TClient) => Policy<TUser, TPrincipal, V>;
};

/** The options a Supabase definition lets `subject` default. */
export type SupabaseDefinitionMiddlewareOptions<TUser = unknown> = Omit<
  SupabaseMiddlewarePermDockOptions<TUser>,
  "subject"
> &
  Partial<Pick<SupabaseMiddlewarePermDockOptions<TUser>, "subject">>;

/**
 * With a `permdock/supabase` definition, `subject` defaults to
 * `subjectFromSupabase(ctx.jwtClaims, definition.subject)`, and memberships are
 * read through the definition's `client`, or, without one, through the
 * `supabaseAdmin` client `withSupabase` contributed. Without either, only the
 * token's claims count. A token's `authz_ver` is checked against the database,
 * never taken as current.
 */
export function createPermDock<
  TUser,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
  TClient extends object = object,
>(
  app: SupabaseMiddlewareDefinition<TUser, TPrincipal, V, TClient>,
  options?: SupabaseDefinitionMiddlewareOptions<TUser>,
): SupabaseMiddlewarePermDock<V>;
export function createPermDock<
  TUser,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
>(
  policy: Policy<TUser, TPrincipal, V>,
  given: SupabaseMiddlewarePermDockOptions<TUser>,
): SupabaseMiddlewarePermDock<V>;
export function createPermDock<
  TUser,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
>(
  policy: Policy<TUser, TPrincipal, V>,
  given: SupabaseDefinitionMiddlewareOptions<TUser> = {},
): SupabaseMiddlewarePermDock<V> {
  type Kernel = ReturnType<typeof createServerPermDock<TUser, TPrincipal, V>>;
  const options = withApp(policy, given);
  const definitionSubject = supabaseOptionsOf(policy);
  const isDefinition = Reflect.has(policy, SUPABASE_OPTIONS);
  const contexts = new WeakMap<Request, SupabaseMiddlewareContext>();
  const tenantOption = options.tenant;

  const contextFor = (request: Request): SupabaseMiddlewareContext =>
    contexts.get(request) ?? { jwtClaims: null };
  const secretKeys = secretKeySubjects(options.secretKeys, policy.permissions);
  const subjectOption = options.subject;
  if (subjectOption === undefined && !isDefinition) {
    throw new TypeError(
      "PermDock: createPermDock needs a subject, or a permdock/supabase definePermDock policy",
    );
  }

  const makeKernel = (target: Policy<TUser, TPrincipal, V>): Kernel =>
    createServerPermDock(
      target,
      compact({
        subject: (request: Request) => {
          const ctx = contextFor(request);
          const service = secretKeySubject(secretKeys, ctx);
          const user =
            service ??
            (subjectOption === undefined
              ? subjectFromSupabase(ctx.jwtClaims, definitionSubject)
              : subjectOption(ctx, request));
          // SAFETY: the kernel passes it to core createPermDock, which accepts TUser, a Subject or null.
          return user as TUser | Promise<TUser>;
        },
        tenant:
          typeof tenantOption === "function"
            ? (
                request: Request,
              ): string | undefined | Promise<string | undefined> =>
                tenantOption(contextFor(request), request)
            : tenantOption,
        context:
          options.context === undefined
            ? undefined
            : (
                request: Request,
              ):
                | RequestContext
                | undefined
                | Promise<RequestContext | undefined> =>
                options.context?.(contextFor(request), request),
        ...instanceOptions(options),
        store: options.store,
        pdp: options.pdp,
        webBotAuth: options.webBotAuth,
        adapter: "supabase-middleware",
        wrap: composeWraps(options.otel, options.wrap),
        deniedResponse: options.deniedResponse,
        // Workaround for supabase/middleware#53: entries get no
        // ExecutionContext, so the app passes `waitUntil`. Read it from the
        // context once the engine exposes it.
        waitUntil: options.waitUntil,
      }),
    );

  const base = makeKernel(policy);
  const kernels = new WeakMap<object, Kernel>([[policy, base]]);
  const handlers = new WeakMap<Kernel, ReturnType<Kernel["permdockHandler"]>>();

  /** The definition bound to the client that reads this request's sources. */
  const kernelFor = async (ctx: SupabaseMiddlewareContext): Promise<Kernel> => {
    if (!isDefinition) {
      return base;
    }
    // SAFETY: a definition carrying SUPABASE_OPTIONS has client(), forClient() and the policy shape.
    const app = policy as unknown as SupabaseMiddlewareDefinition<
      TUser,
      TPrincipal,
      V
    >;
    let client: object | undefined;
    try {
      client = await app.client();
    } catch (error) {
      if (!(error instanceof TypeError)) {
        throw error;
      }
      const admin: unknown = Reflect.get(ctx, "supabaseAdmin");
      client = isRpcCaller(admin) ? admin : undefined;
    }
    if (client === undefined) {
      return base;
    }
    const bound: Policy<TUser, TPrincipal, V> = app.forClient(client);
    const known = kernels.get(bound);
    if (known !== undefined) {
      return known;
    }
    const made = makeKernel(bound);
    kernels.set(bound, made);
    return made;
  };

  const bind = (request: Request, ctx: SupabaseMiddlewareContext): Request => {
    contexts.set(request, ctx);
    return request;
  };

  const withPermDock = defineMiddleware<
    "permdock",
    WithPermDockConfig | undefined,
    SupabaseMiddlewareContext,
    PermDock<V>
  >({
    key: "permdock",
    run:
      (config) =>
      async (
        request,
        ctx,
      ): Promise<Response | { readonly permdock: PermDock<V> }> => {
        bind(request, ctx);
        const kernel = await kernelFor(ctx);
        if (
          config?.protect === undefined &&
          config?.oauthScopes === undefined
        ) {
          const instance = await attached(() => kernel.getPermDock(request));
          return instance.ok
            ? { permdock: instance.permdock }
            : instance.response;
        }
        const loadData = config.data;
        const guard = await kernel.protect(
          config.protect ?? null,
          loadData === undefined
            ? undefined
            : (): unknown => loadData(ctx, request),
          compact({ trusted: config.trusted, oauthScopes: config.oauthScopes }),
        )(request);
        if (!guard.ok) {
          return guard.response;
        }
        return { permdock: guard.permdock };
      },
  });

  const permdockHandler = (): SupabaseMiddlewareHandler => {
    return async (request, ctx): Promise<Response> => {
      bind(request, ctx);
      if (request.method !== "POST" && request.method !== "GET") {
        return methodNotAllowed("GET, POST");
      }
      const kernel = await kernelFor(ctx);
      const handler = handlers.get(kernel) ?? kernel.permdockHandler();
      handlers.set(kernel, handler);
      return request.method === "POST"
        ? handler.POST(request)
        : handler.GET(request);
    };
  };

  return { withPermDock, permdockHandler, openapi: base.openapi };
}
