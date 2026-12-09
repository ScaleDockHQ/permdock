const KEYS: ReadonlySet<string> = new Set([
  "by",
  "combine",
  "mode",
  "stages",
  "fallback",
  "staleOn",
  "excludes",
  "quorum",
  "ttl",
  "escalation",
]);

function isObject(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isCount(value: unknown): boolean {
  return value === undefined || (Number.isInteger(value) && Number(value) >= 1);
}

function isExcludes(value: unknown): boolean {
  return (
    value === undefined ||
    (Array.isArray(value) &&
      value.length > 0 &&
      value.every((item) => isObject(item) && item["kind"] === "relation"))
  );
}

function isEscalation(value: unknown): boolean {
  return (
    value === undefined ||
    (isObject(value) &&
      Number.isInteger(value["after"]) &&
      Number(value["after"]) >= 1 &&
      value["to"] !== undefined)
  );
}

/**
 * `approvalRequirementSchema` as a predicate, for the approval store, which
 * reads every stored request and does not load the JSON Schema checker. A test
 * keeps the two in agreement.
 */
export function isApprovalRequirement(value: unknown): boolean {
  if (!isObject(value) || Object.keys(value).some((key) => !KEYS.has(key))) {
    return false;
  }
  const { combine, mode, fallback, staleOn, stages } = value;
  return (
    (combine === undefined ||
      combine === "any" ||
      combine === "all" ||
      combine === "sequential") &&
    (mode === undefined || mode === "confirm" || mode === "authorize") &&
    (fallback === undefined || fallback === "confirm") &&
    (staleOn === undefined || staleOn === "resource-change") &&
    isExcludes(value["excludes"]) &&
    isCount(value["quorum"]) &&
    isCount(value["ttl"]) &&
    isEscalation(value["escalation"]) &&
    (stages === undefined ||
      (Array.isArray(stages) &&
        stages.every(
          (stage) =>
            isObject(stage) &&
            stage["by"] !== undefined &&
            isCount(stage["quorum"]) &&
            isEscalation(stage["escalation"]),
        )))
  );
}
