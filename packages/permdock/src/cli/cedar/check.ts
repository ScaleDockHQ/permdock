import type { Grant, Permission, Policy } from "../../index.ts";
import type { CommandResult, Finding } from "../core/result.ts";
import type { CedarRule } from "./policies.ts";

import { grantHasRowConditions } from "../../core/row-conditions.ts";
import { listPermissions } from "../../index.ts";
import { DOCS_BASE } from "../core/docs-base.ts";
import { cedarRules } from "./policies.ts";
import { CEDAR_PRINCIPAL, cedarTypes } from "./schema.ts";

/**
 * - `denied`: the Cedar policy permits a role an action PermDock never allows it.
 * - `unknown-action`, `unknown-role`: the name is in no catalog or policy.
 * - `approval`: PermDock asks for an approval first; Cedar does not.
 * - `unconditional`: PermDock allows some rows; Cedar permits all of them.
 * - `unresolved`: the policy names a principal whose roles PermDock cannot know.
 */
export type CedarFindingReason =
  | "denied"
  | "unknown-action"
  | "unknown-role"
  | "approval"
  | "unconditional"
  | "unresolved";

export type CedarFinding = {
  readonly policy: string;
  readonly reason: CedarFindingReason;
  readonly severity: "error" | "warning";
  readonly permission?: string;
  readonly roles?: readonly string[];
  readonly message: string;
};

/** A declared role, or `undefined` for a principal that holds none. */
type Holder = string | undefined;

/** Whether `role` can match the grant: no grantee names another role. */
function reaches(grant: Grant, role: Holder): boolean {
  return [grant.to]
    .flat()
    .every((grantee) => grantee.kind !== "role" || grantee.role === role);
}

function always(grant: Grant): boolean {
  return !grantHasRowConditions(grant) && grant.fields === undefined;
}

type Answer = "denied" | "approval" | "rows" | "allowed";

/**
 * The widest answer PermDock can give a holder of `role`. A grant to a plan, a
 * relation or an actor counts as possible, so `denied` is certain.
 */
function answerFor(
  policy: Policy,
  role: Holder,
  permission: Permission,
): Answer {
  const grants = (policy.index.grantsByKey.get(permission.key) ?? []).filter(
    (grant) => reaches(grant, role),
  );
  if (grants.some((grant) => grant.effect === "deny" && always(grant))) {
    return "denied";
  }
  const allows = grants.filter((grant) => grant.effect === "allow");
  if (allows.length === 0) {
    return "denied";
  }
  const direct = allows.filter((grant) => grant.approval === undefined);
  if (direct.length === 0) {
    return "approval";
  }
  return direct.some(always) &&
    grants.every((grant) => grant.effect === "allow")
    ? "allowed"
    : "rows";
}

function covers(rule: CedarRule, permission: Permission, type: string) {
  return (
    (rule.actions === undefined || rule.actions.includes(permission.key)) &&
    (rule.resourceType === undefined || rule.resourceType === type)
  );
}

/** The roles a `forbid` without conditions always stops for this permission. */
function forbidden(
  rules: readonly CedarRule[],
  role: Holder,
  permission: Permission,
  type: string,
): boolean {
  return rules.some(
    (rule) =>
      rule.effect === "forbid" &&
      !rule.conditional &&
      !rule.oneResource &&
      rule.reach.entity === undefined &&
      (rule.principalType === undefined ||
        rule.principalType === CEDAR_PRINCIPAL) &&
      (rule.reach.roles === undefined ||
        (role !== undefined && rule.reach.roles.has(role))) &&
      covers(rule, permission, type),
  );
}

function unknownNames(
  rule: CedarRule,
  keys: ReadonlySet<string>,
  roles: ReadonlySet<string>,
): readonly CedarFinding[] {
  return [
    ...(rule.actions ?? [])
      .filter((action) => !keys.has(action))
      .map((action) => ({
        policy: rule.id,
        reason: "unknown-action" as const,
        severity: "error" as const,
        message: `${rule.effect}s the action '${action}', which is not a permission of the catalog`,
      })),
    ...[...(rule.reach.roles ?? [])]
      .filter((role) => !roles.has(role))
      .map((role) => ({
        policy: rule.id,
        reason: "unknown-role" as const,
        severity: "error" as const,
        roles: [role],
        message: `${rule.effect}s the role '${role}', which the policy does not declare`,
      })),
  ];
}

/** A permit to everyone also reaches a principal without a role. */
function reached(
  { reach }: CedarRule,
  roles: ReadonlySet<string>,
): readonly Holder[] {
  const named = reach.roles;
  return named === undefined
    ? [...roles, undefined]
    : [...roles].filter((role) => named.has(role));
}

const declared = (found: readonly Holder[]): readonly string[] =>
  found.filter((role) => role !== undefined);

const holders = (found: readonly Holder[]): string =>
  found.map((role) => role ?? "a principal without a role").join(", ");

function permitFindings(
  rule: CedarRule,
  permission: Permission,
  answers: ReadonlyMap<Holder, Answer>,
): readonly CedarFinding[] {
  const base = { policy: rule.id, permission: permission.key };
  const named = (answer: Answer): readonly Holder[] =>
    [...answers].filter(([, given]) => given === answer).map(([role]) => role);
  const denied = named("denied");
  if (rule.reach.entity !== undefined) {
    return denied.length === answers.size
      ? [
          {
            ...base,
            reason: "denied",
            severity: "error",
            message: `permits '${permission.key}' to ${rule.reach.entity}; PermDock allows it to no role`,
          },
        ]
      : denied.length === 0
        ? []
        : [
            {
              ...base,
              reason: "unresolved",
              severity: "warning",
              message: `permits '${permission.key}' to ${rule.reach.entity}, whose roles PermDock cannot know; it denies ${holders(denied)}`,
            },
          ];
  }
  const approval = named("approval");
  const rows = rule.conditional || rule.oneResource ? [] : named("rows");
  return [
    ...(denied.length === 0
      ? []
      : [
          {
            ...base,
            reason: "denied" as const,
            severity: "error" as const,
            roles: declared(denied),
            message: `permits '${permission.key}' to ${holders(denied)}; PermDock denies it`,
          },
        ]),
    ...(approval.length === 0
      ? []
      : [
          {
            ...base,
            reason: "approval" as const,
            severity: "warning" as const,
            roles: declared(approval),
            message: `permits '${permission.key}' to ${holders(approval)}; PermDock asks for an approval first`,
          },
        ]),
    ...(rows.length === 0
      ? []
      : [
          {
            ...base,
            reason: "unconditional" as const,
            severity: "warning" as const,
            roles: declared(rows),
            message: `permits '${permission.key}' to ${holders(rows)} on every resource; PermDock allows it under a condition`,
          },
        ]),
  ];
}

/**
 * Every place where the Cedar policies permit more than the PermDock policy
 * allows. It compares names and roles and never evaluates or translates a
 * condition.
 */
export function cedarFindings(
  policy: Policy,
  rules: readonly CedarRule[],
): readonly CedarFinding[] {
  const permissions = listPermissions(policy.permissions);
  const types = cedarTypes(permissions);
  const keys = new Set(permissions.map((permission) => permission.key));
  const roles = policy.index.declaredRoles;
  const findings: CedarFinding[] = [];
  for (const rule of rules) {
    findings.push(...unknownNames(rule, keys, roles));
    if (rule.effect === "forbid") {
      continue;
    }
    for (const permission of permissions) {
      const type = types.get(permission.resource) ?? "";
      if (!covers(rule, permission, type)) {
        continue;
      }
      const answers = new Map(
        reached(rule, roles)
          .filter((role) => !forbidden(rules, role, permission, type))
          .map((role): [Holder, Answer] => [
            role,
            answerFor(policy, role, permission),
          ]),
      );
      if (answers.size > 0) {
        findings.push(...permitFindings(rule, permission, answers));
      }
    }
  }
  return findings;
}

export function runCedarCheck(input: {
  readonly policy: Policy;
  readonly document: unknown;
  readonly file: string;
  readonly namespace: string;
  readonly strict: boolean;
}): CommandResult {
  const rules = cedarRules(input.document, input.namespace);
  const findings = cedarFindings(input.policy, rules);
  const failed = findings.some(
    (finding) => input.strict || finding.severity === "error",
  );
  const located = findings.map((finding): Finding => ({
    code: finding.reason,
    id: [finding.policy, finding.reason, finding.permission ?? ""].join(":"),
    severity: finding.severity,
    message: `${finding.policy} ${finding.message}`,
    file: input.file,
    docs: `${DOCS_BASE}/cedar`,
  }));
  return {
    code: failed ? 1 : 0,
    output:
      findings.length === 0
        ? `cedar check: ${String(rules.length)} policies permit nothing PermDock denies`
        : findings
            .map(
              (finding) =>
                `${finding.severity} ${finding.policy}: ${finding.reason}: ${finding.message}`,
            )
            .join("\n"),
    data: { policies: rules.length, findings },
    findings: located,
  };
}
