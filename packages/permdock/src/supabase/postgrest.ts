import type {
  CustomRoleContext,
  CustomRoleSource,
  MemberEntry,
  MembershipSource,
  Intent,
  SourceCall,
  SourceMemo,
} from "../core/interfaces.ts";
import type { Policy } from "../core/policy-types.ts";
import type { SubjectCache, SubjectRecord } from "../core/subject-cache.ts";
import type {
  CustomRole,
  Membership,
  Principal,
  Subject,
} from "../core/subject.ts";

import { withApp } from "../core/app.ts";
import { compact, isRecord } from "../core/compact.ts";
import { readMemberships } from "../core/read-memberships.ts";
import { readSubjectRecord } from "../core/subject-cache.ts";
import { nowMillis } from "../core/time.ts";
import { HOOK_API_SCHEMA, hookApiNames, PERMDOCK_SCHEMA } from "./sources.ts";

/**
 * What a supabase-js `rpc` call resolves to: `data` or an `error` with a
 * message.
 */
export type SupabaseRpcResult = {
  readonly data: unknown;
  readonly error: { readonly message: string; readonly code?: string } | null;
};

/**
 * The codes of a function that is not there: PostgREST's `PGRST202` when its
 * schema cache lacks the function (not deployed, or not with these argument
 * names), and Postgres `42883` when the cache still lists a function that was
 * dropped. postgrest-js exports no list of these codes
 * (supabase/supabase-js#3028).
 */
const FUNCTION_NOT_FOUND: ReadonlySet<string> = new Set(["PGRST202", "42883"]);

/** PostgREST's code for a schema it does not expose (`[api] schemas`). */
const SCHEMA_NOT_EXPOSED = "PGRST106";

/** Postgres's code for a missing privilege, such as `execute` on a function. */
const INSUFFICIENT_PRIVILEGE = "42501";

/**
 * The error a failed read throws. A setup that can never succeed (a schema
 * PostgREST does not expose, a function it cannot find, a missing grant) says
 * how to fix it, since every later read fails the same way.
 */
function rpcFailure(
  schema: string,
  fn: string,
  error: { readonly message: string; readonly code?: string },
): Error {
  const fix =
    error.code === SCHEMA_NOT_EXPOSED
      ? ` PostgREST does not expose the ${schema} schema: set supabase.hook.api in permdock.config, regenerate and apply the hook, and pass the same api to postgrestSources or definePermDock (permdock doctor PD159)`
      : error.code !== undefined && FUNCTION_NOT_FOUND.has(error.code)
        ? ` PostgREST cannot find ${schema}.${fn}: run permdock generate, apply the migration, and check the api option matches supabase.hook.api`
        : error.code === INSUFFICIENT_PRIVILEGE
          ? ` the client may not execute ${schema}.${fn}: use a server-side client with the secret key`
          : "";
  return new Error(
    `PermDock: ${schema}.${fn} failed: ${error.message}${fix === "" ? "" : `;${fix}`}`,
    { cause: error },
  );
}

// Structural because of supabase/supabase-js#2902 (exact sub-package pins
// install two postgrest-js copies) and supabase/supabase-js#2949. Import a
// published client interface once supabase-js exports one that every copy
// satisfies.
/**
 * The part of a supabase-js client `postgrestSources` calls:
 * `client.schema(name).rpc(fn, args)`. Pass a client that may execute the
 * function, such as a client on the project's secret key after the grant the
 * docs show.
 */
export type SupabaseRpcClient = {
  schema: (name: string) => {
    rpc: (
      fn: string,
      args: Readonly<Record<string, unknown>>,
    ) => PromiseLike<SupabaseRpcResult>;
  };
};

export type SupabaseRpcCaller = {
  schema: (name: never) => {
    rpc: (fn: never, args: never) => PromiseLike<SupabaseRpcResult>;
  };
};

export function callRpc(
  client: SupabaseRpcCaller,
  schema: string,
  fn: string,
  args: Readonly<Record<string, unknown>>,
): PromiseLike<SupabaseRpcResult> {
  // SAFETY: SupabaseRpcCaller only loosens the parameters for typed clients; every client takes a schema name, a function name and an argument object.
  return (client as unknown as SupabaseRpcClient).schema(schema).rpc(fn, args);
}

export type PostgrestSourcesOptions = {
  /**
   * The `supabase.hook.api` setting the hook file was generated with: the
   * wrappers live in `schema` (default `public`) as `<prefix>subject_for`,
   * `<prefix>members_of` and `<prefix>authz_version_for` (default prefix
   * `permdock_`). It sets the defaults of `schema`, `fn`, `membersFn` and
   * `versionFn`, which still override it.
   */
  readonly api?: { readonly schema?: string; readonly prefix?: string };
  /**
   * Schema of the functions. Default `permdock`, where the hook generates
   * `subject_for` and `members_of`.
   */
  readonly schema?: string;
  /** Function name, for a wrapper in an exposed schema. Default `subject_for`. */
  readonly fn?: string;
  readonly membersFn?: string;
  /**
   * The version-only function `memberships.version` calls. Default
   * `authz_version_for`.
   */
  readonly versionFn?: string;
  /**
   * The function `memberships.customRolesVersion` calls. Default
   * `custom_roles_version_for`.
   */
  readonly rolesVersionFn?: string;
  /**
   * The function that returns both versions as `{ authz, custom_roles }`. A
   * request that needs both in one tick calls it once instead of the two single
   * functions; a missing function is remembered and the single ones answer.
   * Default `authz_versions_for`; `false` never calls it.
   */
  readonly versionsFn?: string | false;
  /**
   * The policy whose declared roles tell custom roles apart. With it,
   * `customRoles` reads nothing while every role the subject holds is declared,
   * and `memberships.version` reads the whole subject in one call when the
   * token claims a custom role, which the custom roles need anyway.
   */
  readonly policy?: Policy;
  /**
   * Called after every function read with its duration and whether the
   * instance's memo answered it. A hook that throws is ignored.
   */
  readonly onSourceCall?: (call: SourceCall) => void;
  /**
   * Subject records shared across instances. `record()` reads it before
   * `subject_for`, at the authorization version the instance resolved, and
   * seeds it with every record it reads. Without it every instance reads
   * `subject_for` itself.
   */
  readonly subjects?: SubjectCache;
  /**
   * Read the memberships of an instance's `tenant` (`getPermDock`'s `tenant`
   * option) through `subject_for(p_user, p_tenant)` instead of every tenant's
   * through `subject_for(p_user)`, so a user in many organisations loads one.
   * An instance with no `tenant`, or an empty one, reads no memberships here:
   * the source never falls back to the all-tenants read.
   * `memberships.globalRolesFor` reads the instance's tenant too, since that
   * record carries the user's global roles. `subject`, `refresh` and `record`
   * still read the whole user. A custom role of another tenant than the
   * instance's is not read. Default `false`.
   */
  readonly tenantScoped?: boolean;
};

export type { SubjectRecord };

export type PostgrestSources = {
  /**
   * Memberships and the authorization version of any principal, and `list`, the
   * live members of one scope instance through `members_of`, for `countHolders`
   * and `whoCan`. Wrap it in `claimsFirst` to read only when the token was
   * truncated.
   */
  readonly memberships: MembershipSource & {
    list: (query: {
      readonly scope: string;
      readonly id: string;
    }) => Promise<MemberEntry[]>;
  };
  /** The custom roles `principal` holds, for `createPermDock`'s `customRoles`. */
  customRoles: (principal: { readonly id: string }) => CustomRoleSource;
  /**
   * The subject the hook would mint for `userId`: anonymous when the user is
   * unknown or suspended.
   */
  subject: (userId: string) => Promise<Subject>;
  /**
   * `subject` with its principal read again: roles, memberships and
   * authorization version come from the database, the token's other claims
   * stay, and `actor`, `delegation`, `session`, `expiresAt` and the context are
   * kept as they were, so a refreshed OAuth client keeps its ceiling. An
   * unknown or suspended user becomes a subject with no principal that still
   * carries the actor and delegation. A subject with no principal is returned
   * as is.
   */
  refresh: <P extends Principal>(subject: Subject<P>) => Promise<Subject<P>>;
  /** The raw record, `undefined` for an unknown user. */
  record: (userId: string) => Promise<SubjectRecord | undefined>;
};

function readMemberEntries(value: unknown): MemberEntry[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.flatMap((item: unknown): MemberEntry[] => {
    if (!isRecord(item) || !isRecord(item["principal"])) {
      return [];
    }
    const id = item["principal"]["id"];
    const [membership] = readMemberships([item["membership"]]).memberships;
    return typeof id === "string" && id !== "" && membership !== undefined
      ? [{ principal: { id }, membership }]
      : [];
  });
}

function versionOf(value: unknown): number | undefined {
  const version = typeof value === "string" ? Number(value) : value;
  return typeof version === "number" && Number.isFinite(version)
    ? version
    : undefined;
}

/**
 * The `{ authz, custom_roles }` an `authz_versions_for` call answers. Either
 * value may be null, for a user or tenant with no version row yet.
 */
function combinedOf(
  data: unknown,
): { readonly authz: unknown; readonly roles: unknown } | undefined {
  if (
    typeof data !== "object" ||
    data === null ||
    !Object.hasOwn(data, "authz") ||
    !Object.hasOwn(data, "custom_roles")
  ) {
    return undefined;
  }
  return {
    authz: Reflect.get(data, "authz"),
    roles: Reflect.get(data, "custom_roles"),
  };
}

/**
 * Uncached version reads of one principal closer together than this count as
 * one request reading the version more than once.
 */
const REPEAT_WINDOW_MS = 1000;
const REPEAT_TRACKED = 1000;

/** Read through `globalThis` so the entry loads on runtimes without `process`. */
function isDevelopment(): boolean {
  const proc: unknown = Reflect.get(globalThis, "process");
  if (typeof proc !== "object" || proc === null) {
    return false;
  }
  const env: unknown = Reflect.get(proc, "env");
  return (
    typeof env === "object" &&
    env !== null &&
    Reflect.get(env, "NODE_ENV") === "development"
  );
}

type VersionRead = {
  readonly intent: Intent | undefined;
  readonly live: boolean;
};

const readLabel = (read: VersionRead, stack: string): string =>
  `  intent ${read.intent ?? "unset"}, ${read.live ? "live" : "not live"}${stack}`;

/**
 * In development, warns once when one principal's version is read twice within
 * `REPEAT_WINDOW_MS`: a request that builds its instance more than once instead
 * of sharing it through `instanceCache` or `permdockFor`. The message names the
 * call stack, the intent and whether each read was live, for both reads.
 */
function repeatedVersionReads(): (userId: string, read: VersionRead) => void {
  if (!isDevelopment()) {
    return () => undefined;
  }
  const last = new Map<
    string,
    { readonly at: number; readonly read: VersionRead; readonly stack: string }
  >();
  let warned = false;
  return (userId, read) => {
    if (warned) {
      return;
    }
    const at = nowMillis();
    const stack = `\n${new Error("version read").stack ?? ""}`;
    const previous = last.get(userId);
    if (previous !== undefined && at - previous.at < REPEAT_WINDOW_MS) {
      warned = true;
      last.clear();
      // oxlint-disable-next-line no-console -- one development hint per sources object for a repeated version read
      console.warn(
        `PermDock: the authorization or custom-role version of one user or tenant was read more than once within a second. Share one instance per request through instanceCache and permdockFor, or pass version: { known }.\nFirst read:\n${readLabel(previous.read, previous.stack)}\nSecond read:\n${readLabel(read, stack)}`,
      );
      return;
    }
    if (last.size >= REPEAT_TRACKED) {
      last.clear();
    }
    last.set(userId, { at, read, stack });
  };
}

/**
 * Membership, custom-role and subject sources over the `subject_for(p_user)`,
 * `authz_version_for(p_user)` and `members_of(p_scope, p_id)` functions
 * `permdock generate --only supabaseHook` writes, for a backend that reaches
 * Postgres only through PostgREST. `memberships.version` reads only the
 * version, so `claimsFirst` with `onStale: 'reread'` reads the full subject
 * only for a stale token; a missing version function throws, and `permdock
 * doctor` PD083 reports it. With `policy`, a token that claims a custom role
 * has its subject read in one `subject_for` call instead, and custom roles are
 * read only for a subject that holds one. It keeps no answers: create it once
 * at module scope, and `getPermDock` shares each read within one instance. Pass
 * `claimsFirst(…, { versions })` to share version reads across instances.
 */
export function postgrestSources(
  client: SupabaseRpcCaller,
  given: PostgrestSourcesOptions = {},
): PostgrestSources {
  const options =
    given.policy === undefined ? given : withApp(given.policy, given);
  const api = options.api;
  const names = api === undefined ? undefined : hookApiNames(api.prefix);
  const schema =
    options.schema ??
    (api === undefined ? PERMDOCK_SCHEMA : (api.schema ?? HOOK_API_SCHEMA));
  const fn = options.fn ?? names?.subjectFor ?? "subject_for";
  const membersFn = options.membersFn ?? names?.membersOf ?? "members_of";
  const versionFn =
    options.versionFn ?? names?.authzVersionFor ?? "authz_version_for";
  const rolesVersionFn =
    options.rolesVersionFn ??
    names?.rolesVersionFor ??
    "custom_roles_version_for";
  const versionsFn =
    options.versionsFn === false
      ? undefined
      : (options.versionsFn ?? names?.versionsFor ?? "authz_versions_for");
  const declared =
    options.policy === undefined
      ? undefined
      : options.policy.index.declaredRoles;
  const onlyDeclared = (held: readonly string[] | undefined): boolean =>
    declared !== undefined &&
    held?.every((name) => declared.has(name)) === true;
  const hook = options.onSourceCall;
  const subjects = options.subjects;
  /**
   * The version each instance (its memo) read, which a cached record must
   * match.
   */
  const resolved = new WeakMap<SourceMemo, Map<string, number>>();
  /** The custom-role version each instance (its memo) read, by tenant. */
  const resolvedRoles = new WeakMap<SourceMemo, Map<string, number>>();
  /**
   * The version reads of an instance still running, which a cached record waits
   * for.
   */
  const pendingRoles = new WeakMap<SourceMemo, Promise<unknown>[]>();
  const noteVersionRead = repeatedVersionReads();
  type Want = {
    readonly user: string;
    readonly tenant?: string;
    readonly settle: (result: SupabaseRpcResult) => void;
    readonly fail: (cause: unknown) => void;
  };
  // Every read queued in one tick, in order; none is ever dropped, so each
  // caller's promise settles.
  const wanted = new WeakMap<
    SourceMemo,
    { authz: Want[]; roles: Want[]; queued: boolean }
  >();
  let combinedMissing = false;
  // A client that throws synchronously rejects instead: the batched reads run
  // in a microtask, where a throw would escape and leave the caller waiting.
  const call = (
    name: string,
    args: Record<string, unknown>,
  ): Promise<SupabaseRpcResult> =>
    new Promise<SupabaseRpcResult>((resolve) => {
      resolve(callRpc(client, schema, name, args));
    });
  const single = (want: Want, kind: "authz" | "roles"): void => {
    (kind === "authz"
      ? call(versionFn, { p_user: want.user })
      : call(rolesVersionFn, { p_tenant: want.tenant })
    ).then(want.settle, want.fail);
  };
  const flush = (memo: SourceMemo): void => {
    const batch = wanted.get(memo);
    wanted.delete(memo);
    if (batch === undefined) {
      return;
    }
    const [authz, ...otherAuthz] = batch.authz;
    const pairIndex =
      authz === undefined
        ? -1
        : batch.roles.findIndex((want) => want.user === authz.user);
    const roles = pairIndex === -1 ? undefined : batch.roles[pairIndex];
    const otherRoles = batch.roles.filter((_, index) => index !== pairIndex);
    for (const want of otherAuthz) {
      single(want, "authz");
    }
    for (const want of otherRoles) {
      single(want, "roles");
    }
    if (authz === undefined) {
      return;
    }
    if (roles === undefined || versionsFn === undefined || combinedMissing) {
      single(authz, "authz");
      if (roles !== undefined) {
        single(roles, "roles");
      }
      return;
    }
    call(versionsFn, { p_user: authz.user, p_tenant: roles.tenant }).then(
      (result) => {
        const both =
          result.error === null ? combinedOf(result.data) : undefined;
        if (both === undefined) {
          // Only a missing function, or an answer of another shape, turns the
          // combined read off for this source. Any other error (a timeout, a
          // 5xx, a stale token) falls back for this batch alone.
          if (
            result.error === null ||
            FUNCTION_NOT_FOUND.has(result.error.code ?? "")
          ) {
            combinedMissing = true;
          }
          single(authz, "authz");
          single(roles, "roles");
          return;
        }
        authz.settle({ data: both.authz, error: null });
        roles.settle({ data: both.roles, error: null });
      },
      (cause: unknown) => {
        authz.fail(cause);
        roles.fail(cause);
      },
    );
  };
  /**
   * A version read of one instance. The user's read and the first tenant read
   * for that user that start in the same tick leave as one `versionsFn` call;
   * every other read in that tick leaves on its own.
   */
  const versionRpc = (
    memo: SourceMemo | undefined,
    kind: "authz" | "roles",
    user: string,
    tenant?: string,
  ): PromiseLike<SupabaseRpcResult> => {
    if (memo === undefined || versionsFn === undefined || combinedMissing) {
      return kind === "authz"
        ? callRpc(client, schema, versionFn, { p_user: user })
        : callRpc(client, schema, rolesVersionFn, { p_tenant: tenant });
    }
    return new Promise<SupabaseRpcResult>((settle, fail) => {
      const batch = wanted.get(memo) ?? { authz: [], roles: [], queued: false };
      const want: Want = {
        user,
        ...(tenant === undefined ? {} : { tenant }),
        settle,
        fail,
      };
      if (kind === "authz") {
        batch.authz.push(want);
      } else {
        batch.roles.push(want);
      }
      wanted.set(memo, batch);
      if (!batch.queued) {
        batch.queued = true;
        queueMicrotask(() => {
          flush(memo);
        });
      }
    });
  };
  const once = <T>(
    memo: SourceMemo | undefined,
    method: string,
    key: string,
    read: () => Promise<T>,
    meta: Pick<SourceCall, "intent" | "live" | "reason"> = {},
  ): Promise<T> => {
    let ran = false;
    const started = performance.now();
    const run = (): Promise<T> => {
      ran = true;
      return read();
    };
    const answer = memo === undefined ? run() : memo(key, run);
    if (hook === undefined) {
      return answer;
    }
    const observe = (error?: unknown): void => {
      try {
        hook({
          source: "postgrest",
          method,
          durationMs: performance.now() - started,
          cached: !ran,
          ...meta,
          ...(error === undefined
            ? {}
            : {
                error:
                  error instanceof Error
                    ? error.message
                    : typeof error === "string"
                      ? error
                      : "the read rejected",
              }),
        });
      } catch {
        // A failing observer never changes the read.
      }
    };
    return answer.then(
      (value) => {
        observe();
        return value;
      },
      (error: unknown) => {
        observe(error);
        throw error;
      },
    );
  };
  const members = async (query: {
    readonly scope: string;
    readonly id: string;
  }): Promise<MemberEntry[]> => {
    const result = await callRpc(client, schema, membersFn, {
      p_scope: query.scope,
      p_id: query.id,
    });
    if (result.error !== null) {
      throw rpcFailure(schema, membersFn, result.error);
    }
    return readMemberEntries(result.data);
  };
  const list = (query: {
    readonly scope: string;
    readonly id: string;
  }): Promise<MemberEntry[]> =>
    once(undefined, `${schema}.${membersFn}`, "", () => members(query));
  const tenantScoped = options.tenantScoped === true;
  const record = (
    userId: string,
    memo?: SourceMemo,
    tenant?: string,
    reason?: SourceCall["reason"],
  ): Promise<SubjectRecord | undefined> =>
    once(
      memo,
      `${schema}.${fn}`,
      tenant === undefined
        ? `${schema}.${fn}:${userId}`
        : `${schema}.${fn}:${userId}\u0000${tenant}`,
      async () => {
        if (memo !== undefined) {
          await Promise.allSettled(pendingRoles.get(memo) ?? []);
        }
        const rolesRead =
          memo === undefined ? undefined : resolvedRoles.get(memo);
        const cached = await subjects?.record(
          userId,
          memo === undefined
            ? undefined
            : (resolved.get(memo)?.get(userId) ?? memo.version),
          rolesRead === undefined ? undefined : Object.fromEntries(rolesRead),
          tenant,
        );
        // A cache that ignores the tenant may answer another tenant's record.
        if (
          cached !== null &&
          cached !== undefined &&
          cached.tenant === tenant
        ) {
          return cached;
        }
        const result = await callRpc(
          client,
          schema,
          fn,
          tenant === undefined
            ? { p_user: userId }
            : { p_user: userId, p_tenant: tenant },
        );
        if (result.error !== null) {
          throw rpcFailure(schema, fn, result.error);
        }
        const parsed = readSubjectRecord(result.data);
        const read =
          parsed === undefined || tenant === undefined
            ? parsed
            : { ...parsed, tenant };
        if (read !== undefined) {
          await subjects?.seed(read);
        }
        return read;
      },
      reason === undefined ? {} : { reason },
    );
  const version = (
    userId: string,
    memo?: SourceMemo,
    intent?: Intent,
  ): Promise<number | undefined> => {
    const live = intent !== "read" && intent !== "database-write";
    return once(
      memo,
      `${schema}.${versionFn}`,
      `${schema}.${versionFn}:${userId}`,
      async () => {
        noteVersionRead(userId, { intent, live });
        const result = await versionRpc(memo, "authz", userId);
        if (result.error !== null) {
          throw rpcFailure(schema, versionFn, result.error);
        }
        const current = versionOf(result.data);
        if (memo !== undefined && current !== undefined) {
          const versions = resolved.get(memo) ?? new Map<string, number>();
          versions.set(userId, current);
          resolved.set(memo, versions);
        }
        return current;
      },
      {
        ...(intent === undefined ? {} : { intent }),
        live,
        reason: live ? "live" : "stale",
      },
    );
  };
  const rolesVersion = (
    tenant: string,
    memo?: SourceMemo,
    user?: string,
  ): Promise<number | undefined> => {
    const read = rolesVersionOnce(tenant, memo, user);
    if (memo !== undefined) {
      pendingRoles.set(memo, [...(pendingRoles.get(memo) ?? []), read]);
    }
    return read;
  };
  const rolesVersionOnce = (
    tenant: string,
    memo?: SourceMemo,
    user?: string,
  ): Promise<number | undefined> =>
    once(
      memo,
      `${schema}.${rolesVersionFn}`,
      `${schema}.${rolesVersionFn}:${tenant}`,
      async () => {
        noteVersionRead(`custom-roles:${tenant}`, {
          intent: undefined,
          live: true,
        });
        const result = await (user === undefined
          ? callRpc(client, schema, rolesVersionFn, { p_tenant: tenant })
          : versionRpc(memo, "roles", user, tenant));
        if (result.error !== null) {
          throw rpcFailure(schema, rolesVersionFn, result.error);
        }
        const current = versionOf(result.data);
        if (memo !== undefined && current !== undefined) {
          const versions = resolvedRoles.get(memo) ?? new Map<string, number>();
          versions.set(tenant, current);
          resolvedRoles.set(memo, versions);
        }
        return current;
      },
    );
  const live = async (
    userId: string,
    memo?: SourceMemo,
    tenant?: string,
    reason?: SourceCall["reason"],
  ): Promise<SubjectRecord | undefined> => {
    const found = await record(userId, memo, tenant, reason);
    return found?.active === true ? found : undefined;
  };
  return {
    memberships: {
      async membershipsFor(principal, query): Promise<Membership[]> {
        if (!tenantScoped) {
          return [
            ...((await live(principal.id, query.memo, undefined, query.reason))
              ?.memberships ?? []),
          ];
        }
        if (query.tenant === undefined || query.tenant === "") {
          return [];
        }
        return [
          ...((await live(principal.id, query.memo, query.tenant, query.reason))
            ?.memberships ?? []),
        ];
      },
      customRolesVersion(query, context): Promise<number | undefined> {
        return rolesVersion(query.tenant, context?.memo, query.id);
      },
      version(principal, context): Promise<number | undefined> {
        return declared !== undefined &&
          principal.customRolesVersion === undefined &&
          !onlyDeclared([
            ...(principal.roles ?? []),
            ...(principal.memberships ?? []).flatMap(
              (membership) => membership.roles,
            ),
          ])
          ? record(principal.id, context?.memo).then(
              (found) => found?.authzVersion,
            )
          : version(principal.id, context?.memo, context?.intent);
      },
      list,
      async globalRolesFor(principal, context): Promise<string[]> {
        // The one-tenant record carries the user's global roles too, so a
        // tenant-scoped source reuses the read `membershipsFor` makes.
        const scopeTo =
          tenantScoped && context?.tenant !== "" ? context?.tenant : undefined;
        return [
          ...((await live(principal.id, context?.memo, scopeTo))?.roles ?? []),
        ];
      },
    },
    customRoles(principal): CustomRoleSource {
      const held = async (
        context: CustomRoleContext | undefined,
        keep: (role: CustomRole) => boolean,
        tenant?: string,
      ): Promise<CustomRole[]> => {
        const scopeTo = tenantScoped ? tenant : undefined;
        if (onlyDeclared(context?.held)) {
          return [];
        }
        if (subjects !== undefined && tenant !== undefined) {
          try {
            await rolesVersion(tenant, context?.memo, principal.id);
          } catch {
            // Without the tenant's version the cache answers by the user's version alone, as before.
          }
        }
        return (
          (await live(principal.id, context?.memo, scopeTo))?.customRoles ?? []
        ).filter(keep);
      };
      const heldInMany = async (
        tenants: readonly string[],
        context: CustomRoleContext | undefined,
      ): Promise<CustomRole[]> => {
        const asked = new Set(tenants);
        if (asked.size === 0 || onlyDeclared(context?.held)) {
          return [];
        }
        if (subjects !== undefined) {
          // Started together so the versions of every tenant share one batch.
          await Promise.allSettled(
            [...asked].map((tenant) =>
              rolesVersion(tenant, context?.memo, principal.id),
            ),
          );
        }
        return (
          (await live(principal.id, context?.memo))?.customRoles ?? []
        ).filter((role) => role.tenant !== undefined && asked.has(role.tenant));
      };
      return {
        rolesFor: (tenant, context) =>
          held(context, (role) => role.tenant === tenant, tenant),
        // A tenant-scoped subject function answers one tenant per call.
        ...(tenantScoped ? {} : { rolesForMany: heldInMany }),
        globalRoles: (context) =>
          held(context, (role) => role.scope === "global"),
        sharedRoles: (context) => held(context, (role) => role.shared === true),
      };
    },
    async subject(userId): Promise<Subject> {
      const found = await live(userId);
      if (found === undefined) {
        return { principal: null, context: {} };
      }
      return {
        principal: compact({
          id: found.id,
          roles: found.roles,
          memberships: found.memberships,
          authzVersion: found.authzVersion,
          suspendedIn: found.suspendedIn,
          disabledIn: found.disabledIn,
          claims: found.claims,
        }),
        context: {},
      };
    },
    async refresh<P extends Principal>(
      subject: Subject<P>,
    ): Promise<Subject<P>> {
      const current = subject.principal;
      if (current === null) {
        return subject;
      }
      const found = await live(current.id);
      if (found === undefined) {
        const { stale: _stale, ...kept } = subject;
        // SAFETY: a subject with no principal is a Subject of any principal type.
        return { ...kept, principal: null } as unknown as Subject<P>;
      }
      const { membershipsTruncated: _truncated, ...rest } = current;
      const { stale: _stale, ...kept } = subject;
      // SAFETY: only roles, memberships and authzVersion change, so the principal keeps its type.
      const principal = compact({
        ...rest,
        roles: found.roles,
        memberships: found.memberships,
        authzVersion: found.authzVersion,
        suspendedIn: found.suspendedIn,
        disabledIn: found.disabledIn,
        claims:
          found.claims === undefined
            ? rest["claims"]
            : {
                ...(isRecord(rest["claims"]) ? rest["claims"] : {}),
                ...found.claims,
              },
      }) as unknown as P;
      return { ...kept, principal };
    },
    record: (userId) => record(userId),
  };
}
