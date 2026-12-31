import type { Assignable } from "./assignable.ts";
import type {
  CheckOptions,
  GrantedKeySets,
  GrantedKeySetsOptions,
} from "./check.ts";
import type { Decision, ExplainedDecision, TraceSkip } from "./decision.ts";
import type { AuthEvent } from "./event-types.ts";
import type { EvalEnv, ListenerMap } from "./events.ts";
import type {
  GrantedPermissionSets,
  GrantedPermissionSetsOptions,
  GrantedPermissionsOptions,
} from "./granted-permissions.ts";
import type { InstanceEnv } from "./instance-env.ts";
import type { MembershipFilter } from "./membership-filter.ts";
import type { OpenUnion } from "./open-union.ts";
import type {
  DecideIdsOptions,
  DecideOptions,
  DeriveOptions,
  LoadedRows,
  PermDock,
  SimulateOptions,
  SnapshotOptions,
  WhereOptions,
  WhereResult,
} from "./permdock.ts";
import type { Permission } from "./permission-types.ts";
import type { Policy } from "./policy-types.ts";
import type { RelationCache } from "./relations.ts";
import type { SimulatePreview } from "./simulate-preview.ts";
import type { ExpandedSnapshot, Snapshot } from "./snapshot-types.ts";
import type { Membership, Principal, Subject } from "./subject.ts";
import type { Within } from "./tenancy.ts";
import type { Role } from "./vocabulary.ts";

import { assertDecision } from "./assert-decision.ts";
import { assignableIn } from "./assignable.ts";
import { checkContext, checkWith, grantedKeySetsWith } from "./check.ts";
import { canAllWith, decideAllWith } from "./checks.ts";
import { compactWithBundle } from "./client-bundle.ts";
import { compact, isReadonlyArray, isRecord } from "./compact.ts";
import { indexCustomRoles } from "./custom-roles.ts";
import { decideForTarget, deniedFor } from "./decide-for.ts";
import { evaluate } from "./evaluate/index.ts";
import { emitSafe, emptyListeners, finish, isDecisionHeard } from "./events.ts";
import { withExpandedView } from "./expanded-view.ts";
import { fieldClassesOf, revealingLeaves } from "./field-classes.ts";
import { pickVisible } from "./fields.ts";
import { filterScopeKeyReader } from "./filter-fast.ts";
import { freezeDeep } from "./freeze.ts";
import { permissionListing, permissionSetsOf } from "./granted-permissions.ts";
import { heldRoleNames, roleLeaf } from "./held-roles.ts";
import { deriveEnv } from "./instance-env.ts";
import {
  heldSlot,
  scopedSubject,
  sharedFor,
  teamShared,
} from "./instance-shared.ts";
import { snapshotOf } from "./instance-snapshot.ts";
import { attachInternals } from "./internals.ts";
import {
  filterIdsFrom,
  mayUseFrom,
  permittedIdsFrom,
  permittedScopeIdsFrom,
} from "./may-use.ts";
import { filterMemberships } from "./membership-filter.ts";
import { getResource, listPermissions } from "./permission-registry.ts";
import { reachablePermissionsOf } from "./reach.ts";
import { pendingRelations, relationReader } from "./relations.ts";
import { audiencesOf } from "./role-rank.ts";
import { resolveScope, scopeList } from "./scopes.ts";
import { previewSubject, simulateEvent } from "./simulate-preview.ts";
import { compactSnapshot } from "./snapshot-compact.ts";
import { collectSnapshotGrants, whereGrant } from "./snapshot-grants.ts";
import { signSnapshot } from "./snapshot-sign.ts";
import { snapshotGrantsOf } from "./snapshot.ts";
import {
  nowSeconds,
  relatesTo,
  scopeField,
  resolveActiveTenant,
  tenantsOf,
} from "./tenancy.ts";
import { ungatedSubject } from "./tenant-authentication.ts";
import { finishThrown, thrownDecision } from "./thrown-decision.ts";
import { subjectInTenant, whereFromGrants } from "./where-scope.ts";

/**
 * Each round reads one more layer: link hops, then the chain, then nested
 * groups.
 */
const LOAD_ROUNDS = 48;

/**
 * The selection `within(scope, id)` makes, with an alias resolved to its
 * declared name. A name the policy does not declare stays as given and matches
 * no membership.
 */
function selectionOf(policy: Policy, scope: string, id: string): Within {
  return Object.freeze({
    scope: resolveScope(scopeList(policy.scopes), scope) ?? scope,
    id,
  });
}

/**
 * Shared read-only listener sets used until an instance registers a listener
 * with `on()`.
 */
const NO_LISTENERS: ListenerMap = Object.freeze(emptyListeners());

export function buildInstance(
  policy: Policy,
  subject: Subject,
  envBase: InstanceEnv,
  within?: Within,
): PermDock {
  let listeners: ListenerMap | undefined;
  const customLookup =
    envBase.customLookup ?? indexCustomRoles(policy, envBase.customRoles);
  const customGrants = customLookup.grants;
  const unknownLevels = customLookup.unknownLevels;
  const unknownQualifiers = customLookup.unknownQualifiers;
  const relationCache: RelationCache = envBase.relationCache ?? new Map();
  const shared = sharedFor(envBase.shared, customLookup);
  const held = heldSlot(teamShared(shared, within), subject);
  // A snapshot lists no grants in a tenant whose authentication rule the subject misses.
  let snapshotSubjectValue: Subject | undefined;
  const snapshotSubjectOf = (): Subject =>
    (snapshotSubjectValue ??= ungatedSubject(
      subject,
      envBase.tenantAuthentication,
      scopeList(policy.scopes),
      nowSeconds,
    ));
  let childEnvValue: InstanceEnv | undefined;
  const childEnvOf = (): InstanceEnv =>
    (childEnvValue ??= { ...envBase, relationCache, customLookup, shared });
  // Every tenant's grants, built on the first `grantedPermissions()` call. The
  // subject, custom grants and simulation flag are fixed for an instance and a
  // snapshot carries no relations, so listing many tenants builds it once.
  let listing: ReturnType<typeof permissionListing> | undefined;
  // Tenant instances `check()` built, kept for this instance only.
  let checkStateValue: ReturnType<typeof checkContext> | undefined;
  const checkStateOf = (): ReturnType<typeof checkContext> =>
    (checkStateValue ??= checkContext(policy));
  const relations = relationReader(
    envBase.relations,
    relationCache,
    policy.resources,
  );
  const assignableAt = (
    tenant: string | undefined,
    scope?: string,
  ): Assignable =>
    assignableIn(
      policy,
      subject,
      envBase.customRoles,
      customGrants,
      tenant,
      tenant === undefined ? undefined : envBase.assignable?.get(tenant),
      nowSeconds(),
      false,
      scope,
    );
  const assignableGlobal = (): Assignable =>
    assignableIn(
      policy,
      subject,
      envBase.customRoles,
      customGrants,
      undefined,
      undefined,
      nowSeconds(),
      true,
    );
  const envFor = (emit: boolean, skipAlternatives = false): EvalEnv => ({
    emit,
    simulated: envBase.simulated,
    skipAlternatives,
    customRoles: envBase.customRoles,
    customGrants,
    customLookup,
    held,
    listeners: listeners ?? NO_LISTENERS,
    sink: envBase.sink,
    limits: envBase.limits,
    limitCache: envBase.limitCache,
    within,
    relations,
    ...(envBase.approvalPolicies === undefined
      ? {}
      : { approvalPolicies: envBase.approvalPolicies }),
    ...(envBase.tenantAuthentication === undefined
      ? {}
      : { tenantAuthentication: envBase.tenantAuthentication }),
  });

  const fieldClassAllowed = (
    permission: Permission,
    data: unknown,
    options: DecideOptions | undefined,
  ): boolean => {
    const field = options?.field;
    if (field === undefined) {
      return true;
    }
    const classes = fieldClassesOf(
      getResource(policy.permissions, permission.resource),
      field,
    );
    if (classes.length === 0) {
      return true;
    }
    const quiet = envFor(false);
    const { field: _field, ...restOptions } = options ?? {};
    const revealOptions: DecideOptions = { ...restOptions, call: "simulate" };
    for (const className of classes) {
      if (permission.meta.reveals?.includes(className) === true) {
        continue;
      }
      const leaves = revealingLeaves(policy, permission.resource, className);
      const revealed = leaves.some(
        (leaf) =>
          evaluate(policy, subject, leaf, data, revealOptions, {
            ...quiet,
            outcomeOnly: true,
          }).outcome === "granted",
      );
      if (!revealed) {
        return false;
      }
    }
    return true;
  };

  const decideImpl = (
    permission: Permission,
    data?: unknown,
    options?: DecideOptions,
  ): Decision => {
    const env = envFor(options?.call !== "simulate", options?.call === "can");
    const startedAt =
      env.emit && isDecisionHeard(env) ? performance.now() : undefined;
    try {
      const decision = evaluate(
        policy,
        subject,
        permission,
        data,
        options ?? {},
        env,
      );
      if (
        decision.outcome === "granted" &&
        !fieldClassAllowed(permission, data, options)
      ) {
        return freezeDeep({
          outcome: "denied",
          denials: [{ role: null, reason: "no-grant" }],
          alternatives: [],
        });
      }
      return decision;
    } catch (error) {
      // A throw comes before `complete` emits, so the denial is heard here.
      const decision = thrownDecision(error, options?.explain === true);
      finishThrown(
        policy,
        subject,
        permission,
        data,
        decision,
        options ?? {},
        env,
        startedAt === undefined ? undefined : performance.now() - startedAt,
      );
      return decision;
    }
  };

  const explainImpl = (
    permission: Permission,
    data?: unknown,
    options?: Omit<DecideOptions, "explain">,
  ): ExplainedDecision => {
    const decision = decideImpl(permission, data, {
      ...options,
      call: options?.call ?? "explain",
      explain: true,
    });
    // SAFETY: evaluate attaches a trace to every decision made with explain: true.
    const explained = decision as ExplainedDecision;
    const named = unknownLevels.filter(
      (entry) => entry.permission === permission.key,
    );
    const qualified = unknownQualifiers.filter(
      (entry) => entry.permission === permission.key,
    );
    return named.length === 0 && qualified.length === 0
      ? explained
      : {
          ...explained,
          trace: {
            ...explained.trace,
            skipped: [
              ...explained.trace.skipped,
              ...named.map((entry): TraceSkip => ({
                role: entry.role,
                permission: entry.permission,
                effect: "allow",
                why: "unknown-level",
                level: entry.level,
              })),
              ...qualified.map((entry): TraceSkip => ({
                role: entry.role,
                permission: entry.permission,
                effect: "allow",
                why: "unknown-qualifier",
                qualifier: entry.qualifier,
              })),
            ],
          },
        };
  };

  // can() returns only whether the outcome is `granted`. While nothing hears
  // the decision it skips the token and the freeze; a sink or a listener gets
  // the same event as before.
  const canImpl = (
    permission: Permission,
    data?: unknown,
    options?: DecideOptions,
  ): boolean => {
    const call = options?.call ?? "can";
    const env = envFor(call !== "simulate", call === "can");
    const unheard =
      envBase.sink === undefined &&
      (listeners === undefined ||
        (listeners.decision.size === 0 &&
          listeners.denied.size === 0 &&
          listeners.approval.size === 0));
    const startedAt = !unheard && env.emit ? performance.now() : undefined;
    try {
      return (
        evaluate(
          policy,
          subject,
          permission,
          data,
          { ...options, call },
          unheard ? { ...env, outcomeOnly: true, checkPayload: true } : env,
        ).outcome === "granted" && fieldClassAllowed(permission, data, options)
      );
    } catch (error) {
      let decision: Decision;
      try {
        decision = thrownDecision(error, false);
      } catch {
        // A configuration mistake answers false and is not a decision.
        return false;
      }
      finishThrown(
        policy,
        subject,
        permission,
        data,
        decision,
        { ...options, call },
        env,
        startedAt === undefined ? undefined : performance.now() - startedAt,
      );
      return false;
    }
  };

  const assertImpl = (
    permission: Permission,
    data?: unknown,
    options?: DecideOptions,
  ): Extract<Decision, { readonly outcome: "granted" }> => {
    const decision = decideImpl(permission, data, {
      ...options,
      call: options?.call ?? "assert",
    });
    return assertDecision(
      policy,
      subject,
      permission,
      data,
      decision,
      options?.onDenied ?? policy.onDenied,
    );
  };

  let mayUseFor: ((permission: Permission) => boolean) | undefined;
  // SAFETY: canImpl, decideImpl, assertImpl and explainImpl each implement every overload of their member.
  const instance: PermDock = {
    can: canImpl as PermDock["can"],
    decide: decideImpl as PermDock["decide"],
    canAll: (checks, options) => canAllWith(canImpl, checks, options),
    decideAll: (checks, options) => decideAllWith(decideImpl, checks, options),
    decideEach(
      permission: Permission,
      rows: readonly unknown[],
      options?: DecideOptions,
    ): readonly Decision[] {
      return Object.freeze(
        rows.map((row) => decideImpl(permission, row, options)),
      );
    },
    async decideIds(
      permission: Permission,
      ids: readonly string[],
      options: DecideIdsOptions,
    ): Promise<readonly Decision[]> {
      const { data, ...decide } = options;
      const invalid = (): Decision => deniedFor(permission, "validation");
      let loaded: LoadedRows;
      try {
        loaded = await data(ids);
      } catch {
        return Object.freeze(ids.map(invalid));
      }
      const resource = getResource(policy.permissions, permission.resource);
      const scopes = scopeList(policy.scopes);
      const root = scopes[0]?.name;
      let byId: ReadonlyMap<string, unknown> | undefined;
      if (loaded instanceof Map) {
        byId = loaded;
      } else if (isReadonlyArray(loaded) && resource !== undefined) {
        const idField = resource.id;
        const indexed = new Map<string, unknown>();
        for (const row of loaded) {
          const key = isRecord(row) ? row[idField] : undefined;
          if (typeof key === "string" && !indexed.has(key)) {
            indexed.set(key, row);
          }
        }
        byId = indexed;
      }
      const rowOf = (id: string): unknown => byId?.get(id);
      const tenants = new Map<string, PermDock>();
      const tenantField =
        root === undefined ? undefined : scopeField(resource, root, scopes);
      const results: Decision[] = [];
      for (const id of ids) {
        const row = rowOf(id);
        if (row === undefined || row === null) {
          results.push(invalid());
          continue;
        }
        const tenant =
          tenantField !== undefined && isRecord(row)
            ? row[tenantField]
            : undefined;
        let target = instance;
        if (typeof tenant === "string" && tenant !== "") {
          target = tenants.get(tenant) ?? instance.tenant(tenant);
          tenants.set(tenant, target);
        }
        results.push(
          target.decide(permission, row, { ...decide, trusted: true }),
        );
      }
      return Object.freeze(results);
    },
    decideFor(
      principalId: string,
      permission: Permission,
      row?: unknown,
    ): Promise<Decision> {
      return decideForTarget(
        subject,
        envBase.principals,
        envBase.targets,
        principalId,
        permission,
        row,
      );
    },
    assert: assertImpl as PermDock["assert"],
    explain: explainImpl as PermDock["explain"],
    permissions: policy.permissions,
    roles: policy.vocabulary?.roles ?? {},
    plans: policy.vocabulary?.plans ?? {},
    filter<T>(
      permission: Permission<string, T, "instance">,
      rows: readonly T[],
      options?: DecideOptions,
    ): T[] {
      const allowed: T[] = [];
      let granted = 0;
      let denied = 0;
      let approvalRequired = 0;
      // A resource that logs reads gets one decision event per granted row,
      // so each row it returns leaves the same evidence as a single check.
      const logged =
        getResource(policy.permissions, permission.resource)?.audit !==
        undefined;
      const quiet: EvalEnv = logged
        ? envFor(true, true)
        : { ...envFor(false, true), outcomeOnly: true };
      const trusted = options?.trusted ?? true;
      const decideOptions: DecideOptions = {
        ...options,
        call: "filter",
        trusted,
      };
      const keyReader =
        rows.length > 1
          ? filterScopeKeyReader(
              policy,
              permission,
              customGrants,
              decideOptions,
              logged,
              trusted,
              subject.delegation !== undefined,
              quiet.approvalPolicies !== undefined,
            )
          : undefined;
      const cache =
        keyReader === undefined
          ? undefined
          : new Map<string, Decision["outcome"]>();
      const filterStartedAt = isDecisionHeard(quiet)
        ? performance.now()
        : undefined;
      for (const row of rows) {
        let outcome: Decision["outcome"];
        const cacheKey = keyReader?.keyOf(row);
        if (cache === undefined || cacheKey === undefined) {
          outcome = evaluate(
            policy,
            subject,
            permission,
            row,
            decideOptions,
            quiet,
          ).outcome;
        } else {
          const hit = cache.get(cacheKey);
          if (hit === undefined) {
            outcome = evaluate(
              policy,
              subject,
              permission,
              row,
              decideOptions,
              quiet,
            ).outcome;
            cache.set(cacheKey, outcome);
          } else {
            outcome = hit;
          }
        }
        if (outcome === "granted") {
          allowed.push(row);
          granted += 1;
        } else if (outcome === "approval-required") {
          approvalRequired += 1;
        } else {
          denied += 1;
        }
      }
      const summary: Decision =
        granted > 0
          ? freezeDeep({
              outcome: "granted",
              subject,
              matched: { role: "*", permission: permission.key },
              token: "pd1.filter",
            })
          : freezeDeep({
              outcome: "denied",
              permission: permission.key,
              denials: [{ role: null, reason: "no-grant" }],
              alternatives: [],
            });
      finish(
        policy,
        subject,
        permission,
        // On a logged resource each granted row already has its own event.
        logged ? undefined : rows[0],
        summary,
        decideOptions,
        { ...quiet, emit: true },
        trusted,
        undefined,
        { granted, denied, approvalRequired },
        filterStartedAt === undefined
          ? undefined
          : performance.now() - filterStartedAt,
      );
      return allowed;
    },
    pick<T>(
      permission: Permission<string, T, "instance">,
      row: T,
      options?: DecideOptions,
    ): Partial<T> {
      if (row === null || typeof row !== "object") {
        return {};
      }
      if (canImpl(permission, row, options) !== true) {
        return {};
      }
      return pickVisible(row, (field) => {
        const next = compact<DecideOptions>({ ...options, field });
        return canImpl(permission, row, next) === true;
      });
    },
    where(permission: Permission, options?: WhereOptions): WhereResult {
      const given = subjectInTenant(subject, options?.tenant);
      const grants = snapshotGrantsOf(
        collectSnapshotGrants(
          policy,
          subject,
          envBase.customRoles,
          nowSeconds(),
          customGrants,
          "held",
          { key: permission.key, lookup: customLookup },
        ),
        whereGrant,
      );
      return whereFromGrants(
        grants,
        compact({
          resource: permission.resource,
          resources: policy.resources,
          graph: envBase.relations !== undefined,
          scopes: scopeList(policy.scopes),
          partitioned: (name: string, key: string) =>
            relatesTo(
              getResource(policy.permissions, permission.resource),
              key,
              name,
              scopeList(policy.scopes),
            ),
          fieldOf: (name: string) =>
            scopeField(
              getResource(policy.permissions, permission.resource),
              name,
              scopeList(policy.scopes),
            ),
          tenant: given.principal?.tenant,
          within,
          now: nowSeconds(),
          subject: given,
        }),
      );
    },
    actions(
      resource: Permission | { readonly [key: string]: unknown },
      data: unknown,
      options?: DecideOptions,
    ): Permission[] {
      // SAFETY: actions takes a leaf or a resource node, the shapes listPermissions walks.
      const fromTree = listPermissions(resource as never);
      const leaves =
        fromTree.length > 0
          ? fromTree
          : "resource" in resource && typeof resource.resource === "string"
            ? listPermissions(policy.permissions).filter(
                (item) => item.resource === resource.resource,
              )
            : [];
      return leaves.filter((item) => canImpl(item, data, options) === true);
    },
    async prefetchRelations(
      permission: Permission,
      rows: readonly unknown[],
    ): Promise<void> {
      if (envBase.relations === undefined) {
        return;
      }
      const quiet: EvalEnv = {
        ...envFor(false),
        simulated: true,
        skipAlternatives: true,
      };
      for (let round = 0; round < LOAD_ROUNDS; round += 1) {
        for (const row of rows) {
          evaluate(
            policy,
            subject,
            permission,
            row,
            { call: "simulate", trusted: true },
            quiet,
          );
        }
        const pending = pendingRelations(relationCache);
        if (pending.length === 0) {
          return;
        }
        // oxlint-disable-next-line no-await-in-loop -- each round's reads depend on the answers of the one before
        await Promise.all(pending);
      }
    },
    // SAFETY: the implementation returns the result type of each simulate overload for its input.
    simulate: ((
      input:
        | readonly (readonly [Permission, unknown?])[]
        | {
            readonly roles?: readonly (string | Role)[];
            readonly memberships?: readonly Membership[];
            readonly tenant?: string;
          },
      options?: SimulateOptions,
    ): Decision[] | PermDock => {
      const evaluated: (readonly [Permission, unknown, Decision])[] = [];
      const quietly = (permission: Permission, data: unknown): Decision => {
        const decision = evaluate(
          policy,
          subject,
          permission,
          data,
          compact<DecideOptions>({
            call: "simulate",
            trusted: true,
            now: options?.now,
          }),
          envFor(false),
        );
        evaluated.push([permission, data, decision]);
        return decision;
      };
      if (isReadonlyArray(input)) {
        const decisions = input.map(([permission, data]) =>
          quietly(permission, data),
        );
        simulateEvent(policy, subject, envFor(false), evaluated);
        return decisions;
      }
      // SAFETY: arrays returned above, so the rest of the union is the preview.
      const preview = input as SimulatePreview;
      return buildInstance(
        policy,
        previewSubject(policy, subject, preview),
        { ...childEnvOf(), simulated: true },
        within,
      );
    }) as PermDock["simulate"],
    // SAFETY: the body returns a Promise exactly when options.signer is set, which is what the overloads say.
    snapshot: ((options?: SnapshotOptions): Snapshot | Promise<string> => {
      const expanded = snapshotOf(
        policy,
        snapshotSubjectOf(),
        compact<Parameters<typeof snapshotOf>[2]>({
          customRoles: envBase.customRoles,
          customGrants,
          assignable: envBase.assignable,
          include: options?.include,
          tenants: options?.tenants,
          omitAssignable: options?.omitAssignable,
          maxGrantsPerTenant: options?.maxGrantsPerTenant,
          simulated: envBase.simulated,
        }),
      );
      const snapshot =
        options?.omitStatic === true
          ? compactWithBundle(policy, expanded)
          : compactSnapshot(expanded);
      if (options?.signer !== undefined) {
        return signSnapshot(
          snapshot,
          options.signer,
          compact({ audience: options.audience }),
        );
      }
      return snapshot;
    }) as PermDock["snapshot"],
    on(event, handler) {
      const map = (listeners ??= emptyListeners());
      // SAFETY: on() types handler by event name, so each set only receives matching handlers.
      const set = map[event] as Set<(payload: unknown) => void>;
      set.add(handler);
      if (event === "auth") {
        for (const queued of envBase.queuedAuth) {
          try {
            // SAFETY: event is 'auth' here, so handler is the auth handler on() was typed with.
            (handler as (payload: AuthEvent) => void)(queued);
          } catch (error) {
            emitSafe(map.error, error, map);
          }
        }
      }
      if (event === "error") {
        for (const queued of envBase.queuedErrors ?? []) {
          try {
            handler(queued);
          } catch {
            // An error handler that throws has nowhere left to report.
          }
        }
      }
      return (): void => {
        set.delete(handler);
      };
    },
    tenant(id: string): PermDock {
      if (subject.principal === null) {
        return buildInstance(policy, subject, childEnvOf(), within);
      }
      const principal = subject.principal;
      const next = scopedSubject(shared, subject, id, () => {
        const activeTenant = resolveActiveTenant(
          principal,
          id,
          scopeList(policy.scopes),
        );
        return freezeDeep(
          compact<Subject>({
            ...subject,
            principal: compact<Principal>({
              ...principal,
              tenant: activeTenant,
              unheldTenant: activeTenant === undefined ? id : undefined,
            }),
          }),
        );
      });
      return buildInstance(policy, next, childEnvOf(), within);
    },
    within(scope: string, id: string): PermDock {
      return buildInstance(
        policy,
        subject,
        childEnvOf(),
        selectionOf(policy, scope, id),
      );
    },
    team(id: string): PermDock {
      return buildInstance(
        policy,
        subject,
        childEnvOf(),
        selectionOf(policy, "team", id),
      );
    },
    memberships(filter?: MembershipFilter): readonly Membership[] {
      return filterMemberships(subject.principal?.memberships ?? [], filter);
    },
    grantedPermissions(
      options?: GrantedPermissionsOptions,
    ): readonly Permission[] {
      listing ??= permissionListing(
        policy,
        snapshotOf(policy, snapshotSubjectOf(), {
          customRoles: envBase.customRoles,
          customGrants,
          omitAssignable: true,
          omitTypeLevel: true,
          tenants: "all",
          ...(envBase.simulated === undefined
            ? {}
            : { simulated: envBase.simulated }),
        }),
      );
      const granted = listing.list(options);
      const tenant = options?.tenant ?? subject.principal?.tenant;
      if (options?.reachable !== true || tenant === undefined) {
        return granted;
      }
      return reachablePermissionsOf(policy, listing.snapshot, granted, {
        subject,
        tenant,
        now: nowSeconds(),
        customRoles: envBase.customRoles,
        customGrants,
      });
    },
    grantedPermissionSets(
      options: GrantedPermissionSetsOptions = {},
    ): GrantedPermissionSets {
      const { tenants, ...filter } = options;
      return permissionSetsOf(tenants ?? instance.tenants(), (tenant) =>
        instance.grantedPermissions({ ...filter, tenant }),
      );
    },
    check(permission: Permission, options?: CheckOptions) {
      return checkWith(checkStateOf(), instance, permission, options);
    },
    grantedKeySets(options?: GrantedKeySetsOptions): GrantedKeySets {
      return grantedKeySetsWith(checkStateOf(), instance, options);
    },
    tenants(): readonly string[] {
      return tenantsOf(subject.principal, scopeList(policy.scopes));
    },
    heldRoles(options?: {
      readonly tenant?: string;
      readonly scope?: string;
      readonly id?: string;
    }): readonly Role[] {
      const names = heldRoleNames(
        policy,
        subject,
        options?.tenant ?? subject.principal?.tenant,
        options?.scope === undefined
          ? undefined
          : compact({ scope: options.scope, id: options.id }),
      );
      return names.map((name) => roleLeaf(policy, name));
    },
    audiences(): readonly string[] {
      return audiencesOf(
        policy,
        heldRoleNames(policy, subject, subject.principal?.tenant),
      );
    },
    assignableRoles(options?: {
      readonly tenant?: string;
      readonly scope?: OpenUnion<"global">;
    }): readonly Role[] {
      if (options?.scope === "global") {
        return assignableGlobal().roles.filter((leaf) => leaf.on === undefined);
      }
      return assignableAt(
        options?.tenant ?? subject.principal?.tenant,
        options?.scope,
      ).roles;
    },
    assignablePermissions(options?: {
      readonly tenant?: string;
      readonly scope?: OpenUnion<"global">;
    }): readonly Permission[] {
      if (options?.scope === "global") {
        return assignableGlobal().permissions;
      }
      const tenant = options?.tenant ?? subject.principal?.tenant;
      return tenant === undefined
        ? []
        : assignableAt(tenant, options?.scope).permissions;
    },
    assignableLevels(
      permission: Permission,
      options?: {
        readonly tenant?: string;
        readonly scope?: OpenUnion<"global">;
      },
    ): readonly string[] {
      const of = (found: Assignable): readonly string[] =>
        (Object.hasOwn(found.levels, permission.key)
          ? found.levels[permission.key]
          : undefined) ?? [];
      if (options?.scope === "global") {
        return of(assignableGlobal());
      }
      const tenant = options?.tenant ?? subject.principal?.tenant;
      return tenant === undefined
        ? []
        : of(assignableAt(tenant, options?.scope));
    },
    mayUse(permission) {
      mayUseFor ??= mayUseFrom(expandedView, instance);
      return mayUseFor(permission);
    },
    mayUseMany(permissions) {
      mayUseFor ??= mayUseFrom(expandedView, instance);
      const use = mayUseFor;
      return permissions.map((permission) => use(permission));
    },
    permittedIds(permission, scope, options) {
      return permittedIdsFrom(
        expandedView,
        instance,
        permission,
        scope,
        options,
      );
    },
    permittedScopeIds(permission, options) {
      return permittedScopeIdsFrom(expandedView, instance, permission, options);
    },
    filterIds(permission, ids) {
      return filterIdsFrom(expandedView, instance, permission, ids);
    },
    async derive(options: DeriveOptions): Promise<PermDock> {
      const env = await deriveEnv(
        policy,
        subject,
        envBase,
        relationCache,
        options,
      );
      return buildInstance(policy, subject, { ...env, shared }, within);
    },
    subject,
  };
  attachInternals(instance, {
    instance,
    policy,
    subject,
    env: envBase,
    within,
    customGrants,
    relations,
    relationCache,
    assignable: (tenant, scope) =>
      tenant === undefined ? assignableGlobal() : assignableAt(tenant, scope),
    now: () => nowSeconds(),
    simulateWith: (run) => {
      const evaluated: (readonly [Permission, unknown, Decision])[] = [];
      const result = run((permission, data, how) => {
        const decision = evaluate(
          policy,
          subject,
          permission,
          data,
          { call: "simulate", trusted: true, ...how },
          envFor(false),
        );
        evaluated.push([permission, data, decision]);
        return decision;
      });
      simulateEvent(policy, subject, envFor(false), evaluated);
      return result;
    },
  });
  function expandedView(key?: string): ExpandedSnapshot {
    return snapshotOf(
      policy,
      snapshotSubjectOf(),
      compact<Parameters<typeof snapshotOf>[2]>({
        customRoles: envBase.customRoles,
        customGrants,
        omitAssignable: true,
        omitTypeLevel: true,
        simulated: envBase.simulated,
        tenants: key === undefined ? undefined : "all",
        only: key === undefined ? undefined : { key, lookup: customLookup },
      }),
    );
  }
  return Object.freeze(withExpandedView(instance, expandedView));
}
