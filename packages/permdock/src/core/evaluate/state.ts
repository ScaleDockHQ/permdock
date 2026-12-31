import type { Denial, Obligation } from "../decision.ts";
import type { Evaluate } from "../evaluation-alternatives.ts";
import type { Tracer } from "../evaluation-trace.ts";
import type { EvalEnv } from "../events.ts";
import type { DecideOptions } from "../permdock.ts";
import type { Permission, ResourceNode } from "../permission-types.ts";
import type { Grant, Policy } from "../policy-types.ts";
import type { expandRoleNames } from "../role-loading.ts";
import type { Scope } from "../scopes.ts";
import type { CustomRole, Membership, Subject } from "../subject.ts";
import type { ResourceRoleWalk } from "../tenancy.ts";

export type Rows = { readonly current: unknown; readonly next: unknown };

export type Allow = {
  readonly grant: Grant;
  readonly membership?: Membership;
  readonly obligations?: readonly Obligation[];
  readonly breakGlass?: true;
};

export type Candidate = { readonly grant: Grant; readonly custom?: CustomRole };

export type BreakGlass = {
  readonly grant: Grant | undefined;
  readonly obligations: readonly Obligation[];
  readonly overrides: ReadonlySet<string>;
  readonly denial: Denial | undefined;
};

export type HeldRoles = {
  readonly global: ReturnType<typeof expandRoleNames>;
  readonly matching: ReadonlySet<string>;
  /** Candidates for scopes rooted in the active tenant, in membership order. */
  readonly tenantCandidates: readonly Membership[] | undefined;
  /**
   * All owners in this selection, including memberships that can expire between
   * calls.
   */
  readonly byOwner: ReadonlyMap<string, readonly Membership[]> | undefined;
  readonly denials: Denial[];
};

/**
 * The held roles of one frozen subject, kept by the instance between calls.
 * `evaluate` reads it only for that subject and copies `denials`, which a call
 * appends to.
 */
export type HeldSlot = {
  readonly subject: Subject;
  roles: HeldRoles | undefined;
  /** Only the last resource's candidates, never which ones were granted. */
  siblings?: {
    readonly resource: string;
    readonly leaves: readonly Permission[];
  };
  /**
   * Whether no membership is suspended down to a list of permissions, so the
   * subject stands for every permission as it is.
   */
  whole: boolean | undefined;
};

/** The inputs every stage of one `evaluate` call reads. */
export type EvaluationCall = {
  readonly policy: Policy;
  readonly given: Subject;
  readonly subject: Subject;
  readonly permission: Permission;
  readonly options: DecideOptions;
  readonly env: EvalEnv;
  readonly now: number;
  /**
   * High-resolution start timestamp when a decision listener or sink is
   * attached.
   */
  readonly startedAt: number | undefined;
  readonly resource: ResourceNode | undefined;
  readonly tracer: Tracer | undefined;
  /** `evaluate` itself, which alternatives and inherited verdicts call again. */
  readonly evaluate: Evaluate;
};

/**
 * One call after validation: its rows, held roles, and the denials and allows
 * the grant stages collect.
 */
export type EvaluationState = EvaluationCall &
  Rows & {
    readonly scopes: readonly Scope[];
    readonly roles: HeldRoles;
    readonly purposes: readonly string[];
    readonly walkRole: ResourceRoleWalk | undefined;
    readonly denials: Denial[];
    readonly allows: Allow[];
  };
