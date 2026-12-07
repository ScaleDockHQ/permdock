import type {
  ApprovalRequiredDecision,
  Decision,
  GrantedDecision,
} from "../core/decision.ts";
import type {
  DecisionDescription,
  DescribeMessages,
  DescribeOptions,
} from "../core/describe.ts";
import type { PermDock } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type { Role } from "../core/vocabulary.ts";
import type { ClientStore } from "./store.ts";
import type {
  ApprovalHandle,
  ClientPermDock,
  FieldView,
  FilterResult,
  GateMode,
  GateView,
  PermissionSet,
  PermissionState,
  RedactedRow,
  RedactionView,
  SubjectView,
  TenantView,
  RolesOptions,
} from "./types.ts";

import { describe, requiredPlans } from "../core/describe.ts";
import { isThenable } from "../core/thenable.ts";

export type AssignablePermissionsView = {
  readonly permissions: readonly Permission[];
  /** `server-only` when the list comes from a local snapshot. */
  readonly status: "ready" | "server-only";
};

/**
 * The permissions the subject may hand out, and whether the server must confirm
 * them.
 */
export function assignablePermissionsView(
  permdock: Pick<ClientPermDock, "assignablePermissions" | "snapshot">,
  options: { readonly tenant?: string } = {},
): AssignablePermissionsView {
  let local = false;
  try {
    const snapshot = permdock.snapshot();
    local = !isThenable(snapshot) && snapshot.local === true;
  } catch {
    local = true;
  }
  return {
    permissions: permdock.assignablePermissions(
      options.tenant === undefined ? {} : { tenant: options.tenant },
    ),
    status: local ? "server-only" : "ready",
  };
}

export function permissionSet(
  store: ClientStore,
  permissions: readonly Permission[],
  data: unknown,
): PermissionSet {
  const granted: Permission[] = [];
  const byKey: Record<string, PermissionState> = {};
  for (const permission of permissions) {
    const state = store.permissionState(permission, data);
    byKey[permission.key] = state;
    if (state.allowed) {
      granted.push(permission);
    }
  }
  const base: PermissionSet = {
    granted,
    get(permission: Permission): PermissionState | undefined {
      return byKey[permission.key];
    },
  };
  return new Proxy(base, {
    get(target, prop, receiver): unknown {
      if (typeof prop === "string" && Object.hasOwn(byKey, prop)) {
        return byKey[prop];
      }
      return Reflect.get(target, prop, receiver);
    },
  });
}

export function filterResult<T>(
  permdock: ClientPermDock,
  permission: Permission<string, T, "instance">,
  rows: readonly T[],
): FilterResult<T> {
  // SAFETY: filter returns a fresh array; the next line sets partial on it.
  const result = permdock.filter(permission, rows) as T[] & {
    partial: boolean;
  };
  result.partial = permdock.where(permission).partial;
  return result;
}

export function tenantView(permdock: ClientPermDock): TenantView {
  return {
    tenant: permdock.subject.principal?.tenant ?? null,
    tenants: permdock.tenants(),
    switchTo: (id: string) => permdock.refresh({ tenant: id }),
    status: permdock.status(),
  };
}

export function rolesView(
  permdock: ClientPermDock,
  options: RolesOptions,
): { readonly roles: readonly Role[] } {
  return {
    roles: permdock.heldRoles({
      ...(options.tenant === undefined ? {} : { tenant: options.tenant }),
      ...(options.scope === undefined ? {} : { scope: options.scope }),
      ...(options.id === undefined ? {} : { id: options.id }),
    }),
  };
}

export function subjectView(permdock: ClientPermDock): SubjectView {
  const snapshot = permdock.snapshot();
  return {
    principal: permdock.subject.principal,
    actor: permdock.subject.actor,
    delegation: permdock.subject.delegation,
    expiresAt: permdock.subject.expiresAt,
    simulated:
      typeof snapshot === "object" &&
      snapshot !== null &&
      "simulated" in snapshot &&
      snapshot.simulated === true,
  };
}

type DecidePermDock = {
  readonly decide: (permission: Permission, data?: unknown) => Decision;
};

/**
 * What `Protected` renders: `pending` while an endpoint answer is in flight,
 * `approval` for an approval-required decision, `denied` for any other denial.
 */
export type ProtectedView =
  | (PermissionState & { readonly slot: "pending" | "denied" })
  | {
      readonly allowed: false;
      readonly status: PermissionState["status"];
      readonly decision: ApprovalRequiredDecision;
      readonly slot: "approval";
    }
  | {
      readonly allowed: true;
      readonly status: PermissionState["status"];
      readonly decision: GrantedDecision;
      readonly slot: "default";
    };

/**
 * The root's view of another tenant for a `Protected` with a `tenant` prop;
 * `undefined` answers the active one.
 */
export function scopedTenant(
  root: PermDock,
  tenant: string | undefined,
): PermDock | undefined {
  return tenant === undefined ? undefined : root.tenant(tenant);
}

/**
 * An instance whose every read answers from `current()`, so a held reference
 * follows the store.
 */
export function livePermDock(current: () => ClientPermDock): ClientPermDock {
  // SAFETY: the empty target is never read; the get trap answers from the store's current instance.
  return new Proxy({} as ClientPermDock, {
    get(_target, prop, _receiver): unknown {
      return Reflect.get(current(), prop);
    },
  });
}

/**
 * `local` answers the active tenant; `scoped`, the root's view of another
 * tenant, is decided on the spot and shares the root's `pending` and `stale`.
 */
export function protectedView(
  local: PermissionState,
  root: ClientPermDock,
  permission: Permission,
  data: unknown,
  scoped: PermDock | undefined,
): ProtectedView {
  const state =
    scoped === undefined ? local : decideIn(root, scoped, permission, data);
  if (state.status === "pending") {
    return { ...state, slot: "pending" };
  }
  const decision = state.decision;
  if (decision.outcome === "approval-required") {
    return { allowed: false, status: state.status, decision, slot: "approval" };
  }
  if (!state.allowed || decision.outcome !== "granted") {
    return { ...state, slot: "denied" };
  }
  return { allowed: true, status: state.status, decision, slot: "default" };
}

function decideIn(
  root: ClientPermDock,
  scoped: PermDock,
  permission: Permission,
  data: unknown,
): PermissionState {
  // SAFETY: decide's instance and collection overloads share one implementation that takes either kind.
  const decision = (scoped as DecidePermDock).decide(permission, data);
  const status = root.status();
  return {
    allowed: decision.outcome === "granted",
    status: status === "pending" || status === "stale" ? status : "ready",
    decision,
  };
}

export function approvalHandle(
  store: ClientStore,
  decision: Decision,
): ApprovalHandle {
  return {
    state: store.approvalState(decision),
    token:
      decision.outcome === "approval-required" ? decision.token : undefined,
    request: (note?: string) => store.requestApproval(decision, note),
  };
}

/** Provider-wide content for the `Protected` slots a component leaves out. */
export type SlotDefaults<P, F, A = F> = {
  readonly pending?: P;
  readonly denied?: F;
  readonly approval?: A;
};

/**
 * The content `Protected` renders for a non-default slot. Its own prop wins
 * over the provider default; `approval` falls back to `denied`, first the
 * component's, then the provider's.
 */
export function slotContent<P, F, A>(
  slot: "pending",
  own: SlotDefaults<P, F, A>,
  defaults: SlotDefaults<P, F, A> | undefined,
): P | undefined;
export function slotContent<P, F, A>(
  slot: "denied",
  own: SlotDefaults<P, F, A>,
  defaults: SlotDefaults<P, F, A> | undefined,
): F | undefined;
export function slotContent<P, F, A>(
  slot: "approval",
  own: SlotDefaults<P, F, A>,
  defaults: SlotDefaults<P, F, A> | undefined,
): F | A | undefined;
export function slotContent<P, F, A>(
  slot: "pending" | "denied" | "approval",
  own: SlotDefaults<P, F, A>,
  defaults: SlotDefaults<P, F, A> | undefined,
): P | F | A | undefined {
  switch (slot) {
    case "pending":
      return own.pending ?? defaults?.pending;
    case "denied":
      return own.denied ?? defaults?.denied;
    case "approval":
      return (
        own.approval ?? own.denied ?? defaults?.approval ?? defaults?.denied
      );
    default: {
      const exhausted: never = slot;
      return exhausted;
    }
  }
}

/** `describe` with the provider's `messages`; a call's own `messages` win. */
export function describeWith(
  messages: DescribeMessages | undefined,
): (decision: Decision, options?: DescribeOptions) => DecisionDescription {
  return (decision, options) =>
    describe(
      decision,
      messages === undefined || options?.messages !== undefined
        ? options
        : { ...options, messages },
    );
}

/**
 * The `GateView` of a permission state; `describeDecision` localises the
 * reason.
 */
export function gateView(
  state: PermissionState,
  describeDecision: (decision: Decision) => DecisionDescription,
  mode: GateMode = "disable",
): GateView {
  const pending = state.status === "pending";
  const needsApproval = state.decision.outcome === "approval-required";
  const allowed = state.allowed && !pending;
  return {
    allowed,
    pending,
    hidden: mode === "hide" && !allowed && !pending && !needsApproval,
    disabled: !allowed,
    needsApproval,
    upgrade: requiredPlans(state.decision),
    reason: describeDecision(state.decision),
    decision: state.decision,
  };
}

/**
 * The `RedactionView` of one row: each field is decided with `{ field }`
 * against the snapshot, once, on first read. A pending snapshot or a decision
 * the server must make hides the field.
 */
export function redactionView<T, R extends Partial<T>>(
  permdock: ClientPermDock,
  permission: Permission<string, T, "instance">,
  row: R,
  describeDecision: (decision: Decision) => DecisionDescription,
): RedactionView<RedactedRow<T, R>> {
  const pending = permdock.status(permission, row) === "pending";
  const allowed = !pending && permdock.can(permission, row);
  const fields = new Map<string, FieldView>();
  const field = (name: string): FieldView => {
    const known = fields.get(name);
    if (known !== undefined) {
      return known;
    }
    const decision = permdock.decide(permission, row, { field: name });
    const view: FieldView = {
      visible: allowed && decision.outcome === "granted",
      pending,
      upgrade: requiredPlans(decision),
      reason: describeDecision(decision),
      decision,
    };
    fields.set(name, view);
    return view;
  };
  return { allowed, pending, visible: (name) => field(name).visible, field };
}
