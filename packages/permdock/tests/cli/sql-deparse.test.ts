import { describe, expect, it } from "vitest";

import { parseSqlFile, readPolicy } from "../../src/cli/sql/ast.ts";
import { deparseExpression } from "../../src/cli/sql/deparse.ts";

describe(deparseExpression, () => {
  it("returns the text of an expression that parses back to itself", async () => {
    const [node] = await parseSqlFile(
      "create policy p on docs for select using (exists (select 1 from m where m.org = docs.org and m.role = any(array['a', 'b'])));",
    );
    const policy = node === undefined ? undefined : readPolicy(node);
    await expect(
      deparseExpression(policy?.using, "policy p using"),
    ).resolves.toContain("m.role = ANY (ARRAY['a', 'b'])");
  });

  it("refuses text that parses back to another expression", async () => {
    // One-argument AND: the parser never writes it, and the deparser prints
    // the bare argument, which parses back as a column.
    const lone = {
      BoolExpr: {
        boolop: "AND_EXPR",
        args: [{ ColumnRef: { fields: [{ String: { sval: "a" } }] } }],
      },
    };
    await expect(deparseExpression(lone, "policy p using")).rejects.toThrow(
      "PermDock CLI: rls import: policy p using: pgsql-parser writes the expression back as a, which does not parse to the same expression",
    );
  });
});
