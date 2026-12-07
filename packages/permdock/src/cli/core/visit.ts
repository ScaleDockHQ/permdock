import type { VisitorObject } from "oxc-parser";

import { oxc } from "./optional.ts";

type Handler = (node: unknown) => void;

type Keys = Readonly<Record<string, readonly string[] | undefined>>;

function visitorKeys(): Keys {
  return oxc().visitorKeys;
}

/**
 * Calls `enter` on every node of an Oxc tree in source order, and `exit` once
 * its children are done. It walks the same keys in the same order as
 * oxc-parser's `Visitor`, but builds no visitor. Workaround for
 * oxc-project/oxc#25510: oxc-parser 0.161.0 keeps every `Visitor`'s handlers
 * and their closures for the life of the process, so one `Visitor` per file
 * held most of the 1 GB `permdock doctor` kept on a 9,000-file project. Switch
 * back to `Visitor` once a release frees them.
 */
function walkTree(
  root: unknown,
  enter: (node: unknown, type: string) => void,
  exit: (node: unknown, type: string) => void,
): void {
  const keys = visitorKeys();
  const step = (value: unknown): void => {
    if (Array.isArray(value)) {
      for (const item of value) {
        step(item);
      }
      return;
    }
    if (value === null || typeof value !== "object" || !("type" in value)) {
      return;
    }
    const { type } = value;
    const children = typeof type === "string" ? keys[type] : undefined;
    if (typeof type !== "string" || children === undefined) {
      return;
    }
    enter(value, type);
    for (const key of children) {
      step(Reflect.get(value, key));
    }
    exit(value, type);
  };
  step(root);
}

/**
 * `new Visitor(handlers).visit(program)` without the `Visitor`: a handler named
 * by a node type runs on enter, one named `<type>:exit` on exit.
 */
export function visitTree(program: unknown, handlers: VisitorObject): void {
  // SAFETY: a VisitorObject maps node type names, with an optional `:exit` suffix, to handlers that take that node.
  const table = handlers as Readonly<Record<string, Handler | undefined>>;
  const exits = new Map<string, Handler | undefined>();
  walkTree(
    program,
    (node, type) => {
      table[type]?.(node);
    },
    (node, type) => {
      let handler = exits.get(type);
      if (!exits.has(type)) {
        handler = table[`${type}:exit`];
        exits.set(type, handler);
      }
      handler?.(node);
    },
  );
}

/**
 * Every node in source order with its parent and ancestors: Oxc nodes carry no
 * parent, so the walk keeps a stack.
 */
export function walkNodes<Node>(
  program: unknown,
  visit: (
    node: Node,
    parent: Node | undefined,
    ancestors: readonly Node[],
  ) => void,
): void {
  const stack: Node[] = [];
  walkTree(
    program,
    (node) => {
      // SAFETY: every value the walk enters is an Oxc node with a `type`, which `Node` describes as an all-optional view.
      const current = node as Node;
      visit(current, stack.at(-1), stack);
      stack.push(current);
    },
    () => {
      stack.pop();
    },
  );
}
