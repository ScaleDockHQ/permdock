import type { ApprovalPrompt } from "./approval-prompt.ts";

/** One labelled line of an approval prompt. */
export type OperationFact = { readonly label: string; readonly value: string };

const UNITS: readonly (readonly [number, string])[] = [
  [86_400, "day"],
  [3600, "hour"],
  [60, "minute"],
  [1, "second"],
];

function span(seconds: number): string {
  for (const [size, unit] of UNITS) {
    if (seconds % size === 0) {
      const count = seconds / size;
      return `${String(count)} ${unit}${count === 1 ? "" : "s"}`;
    }
  }
  return `${String(seconds)} seconds`;
}

function oneLine(value: string): string {
  return value.replaceAll(/\s+/gu, " ").trim();
}

/**
 * What a prompt's operation says about itself, as the lines an email or chat
 * card shows, each on one line. Values are text the application wrote: escape
 * them for the channel.
 */
export function operationFacts(
  operation: ApprovalPrompt["operation"],
): readonly OperationFact[] {
  if (operation === undefined) {
    return [];
  }
  const { explanation, reversible, undoWindow } = operation;
  const facts: (readonly [string, string | undefined])[] = [
    ["Description", operation.description],
    ["Risk", operation.risk],
    [
      "Reversible",
      reversible === false
        ? "no"
        : undoWindow === undefined
          ? reversible === true
            ? "yes"
            : undefined
          : `yes, within ${span(undoWindow)}`,
    ],
    ["Intent", explanation?.intent],
    ["Impact", explanation?.impact],
    ["Data", explanation?.data],
    ["Rollback", explanation?.rollback],
    [
      "Tags",
      operation.tags === undefined || operation.tags.length === 0
        ? undefined
        : operation.tags.join(", "),
    ],
  ];
  return facts.flatMap(([label, value]) =>
    value === undefined ? [] : [{ label, value: oneLine(value) }],
  );
}
