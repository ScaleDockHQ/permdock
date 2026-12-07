import { Visitor, parseSync } from "oxc-parser";
import { describe, expect, it } from "vitest";

import { visitTree, walkNodes } from "../../src/cli/core/visit.ts";

const SOURCE = `import { can } from "permdock";
export async function load(id: string) {
  const row = await db.get(id, { as: "x" });
  return can(row) ? [row, ...rest] : null;
}
class A { #b = 1; get c() { return this.#b; } }
`;

type Node = { readonly type: string; readonly start: number };

function events(visit: (handlers: Record<string, unknown>) => void): string[] {
  const seen: string[] = [];
  const handlers: Record<string, unknown> = {};
  for (const type of [
    "Program",
    "FunctionDeclaration",
    "CallExpression",
    "Identifier",
    "Literal",
    "ArrayExpression",
    "PropertyDefinition",
    "PrivateIdentifier",
  ]) {
    handlers[type] = (node: Node) => seen.push(`${type}@${node.start}`);
    handlers[`${type}:exit`] = (node: Node) =>
      seen.push(`${type}:exit@${node.start}`);
  }
  visit(handlers);
  return seen;
}

describe(visitTree, () => {
  it("calls enter and exit handlers in the order oxc-parser's Visitor does", () => {
    const { program } = parseSync("file.ts", SOURCE);
    const ours = events((handlers) => {
      // SAFETY: the test builds a VisitorObject from type names.
      visitTree(program, handlers as never);
    });
    const theirs = events((handlers) => {
      // SAFETY: the test builds a VisitorObject from type names.
      new Visitor(handlers as never).visit(program);
    });
    expect(ours.length).toBeGreaterThan(20);
    expect(ours).toStrictEqual(theirs);
  });
});

describe(walkNodes, () => {
  it("passes each node's parent and ancestors", () => {
    const { program } = parseSync("file.ts", "f(a.b);");
    const seen: string[] = [];
    walkNodes<Node>(program, (node, parent, ancestors) => {
      seen.push(`${node.type}<${parent?.type ?? "-"}:${ancestors.length}`);
    });
    expect(seen).toStrictEqual([
      "Program<-:0",
      "ExpressionStatement<Program:1",
      "CallExpression<ExpressionStatement:2",
      "Identifier<CallExpression:3",
      "MemberExpression<CallExpression:3",
      "Identifier<MemberExpression:4",
      "Identifier<MemberExpression:4",
    ]);
  });
});
