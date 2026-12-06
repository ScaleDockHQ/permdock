import type { VisitorObject } from "oxc-parser";

import { createVisitor, visitorKeyTypes } from "../core/optional.ts";

/**
 * An all-optional view of an Oxc ESTree node; Oxc sets `start` and `end` on
 * every node.
 */
export type Estree = {
  readonly type: string;
  readonly start: number;
  readonly end: number;
  readonly name?: string;
  readonly value?: unknown;
  readonly object?: Estree;
  readonly property?: Estree;
  readonly computed?: boolean;
  readonly shorthand?: boolean;
  readonly callee?: Estree;
  readonly arguments?: readonly Estree[];
  readonly init?: Estree | null;
  readonly id?: Estree | null;
  readonly source?: Estree | null;
  readonly specifiers?: readonly Estree[];
  readonly local?: Estree;
  readonly imported?: Estree;
  readonly exported?: Estree;
  readonly declaration?: Estree | null;
  readonly declarations?: readonly Estree[];
  readonly body?: Estree | readonly Estree[];
  readonly properties?: readonly Estree[];
  readonly key?: Estree;
  readonly elements?: readonly (Estree | null)[];
  readonly params?: readonly Estree[];
  readonly param?: Estree | null;
  readonly parameter?: Estree;
  readonly left?: Estree;
  readonly right?: Estree;
  readonly argument?: Estree | null;
  readonly cases?: readonly Estree[];
  readonly consequent?: Estree | readonly Estree[];
  readonly typeParameters?: Estree | null;
};

export type Edit = {
  readonly start: number;
  readonly end: number;
  readonly text: string;
};

export function nameOf(node: Estree | null | undefined): string | undefined {
  if (node?.type === "Literal") {
    return typeof node.value === "string" ? node.value : undefined;
  }
  return node?.name;
}

export function nodes(value: unknown): readonly Estree[] {
  return Array.isArray(value) ? value.filter(isNode) : [];
}

function isNode(value: unknown): value is Estree {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * A child node under a field `Estree` types as something else (`value`, a type
 * parameter's `name`).
 */
export function child(node: Estree, field: string): Estree | undefined {
  const value: unknown = Reflect.get(node, field);
  return isNode(value) ? value : undefined;
}

export function applyEdits(source: string, edits: readonly Edit[]): string {
  let out = source;
  // At one start, the replacement goes in before the insertion that precedes it.
  for (const item of edits.toSorted(
    (a, b) => b.start - a.start || b.end - a.end,
  )) {
    out = out.slice(0, item.start) + item.text + out.slice(item.end);
  }
  return out;
}

export type LineAt = (index: number) => {
  readonly line: number;
  readonly lineStart: number;
};

export function lineIndex(source: string): LineAt {
  const starts = [0];
  for (let i = 0; i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return (index) => {
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if ((starts[mid] ?? 0) <= index) {
        low = mid;
      } else {
        high = mid - 1;
      }
    }
    return { line: low + 1, lineStart: starts[low] ?? 0 };
  };
}

/**
 * Every node in source order with its parent and ancestors: Oxc nodes carry no
 * parent, so enter and exit keep a stack.
 */
export function walk(
  program: Estree,
  visit: (
    node: Estree,
    parent: Estree | undefined,
    ancestors: readonly Estree[],
  ) => void,
): void {
  const stack: Estree[] = [];
  const handlers: Record<string, (node: Estree) => void> = {};
  for (const type of visitorKeyTypes()) {
    handlers[type] = (node) => {
      visit(node, stack.at(-1), stack);
      stack.push(node);
    };
    handlers[`${type}:exit`] = () => {
      stack.pop();
    };
  }
  // SAFETY: one handler per type in the visitor keys; Estree is an all-optional view of every Oxc node, and `program` is the parse result.
  createVisitor(handlers as VisitorObject).visit(program as never);
}
