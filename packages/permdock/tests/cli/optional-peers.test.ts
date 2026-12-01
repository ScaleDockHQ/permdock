import { describe, expect, it } from "vitest";

import { CliError } from "../../src/cli/core/errors.ts";
import { jiti, loadSync, oxc, parseTree } from "../../src/cli/core/optional.ts";

describe("optional CLI peers", () => {
  it("loads the installed peers", () => {
    expect(oxc().parseSync("a.ts", "export const a = 1;").errors).toStrictEqual(
      [],
    );
    expect(jiti().createJiti).toBeTypeOf("function");
  });

  it("parses the tree, comments and errors parseSync gives", () => {
    const sources = [
      [
        "a.ts",
        'import { a } from "./a";\n// note\nexport const b = /x+/giu.test(`${a}`) ? 10n : <T,>(v: T) => v;',
      ],
      [
        "b.tsx",
        "export const view = <div>{items.map((i) => <b key={i} />)}</div>;",
      ],
      ["c.ts", "export const broken = ;"],
    ] as const;
    for (const [file, text] of sources) {
      const tree = parseTree(file, text);
      const json = oxc().parseSync(file, text);
      expect(tree.program).toStrictEqual(json.program);
      expect(tree.comments).toStrictEqual(json.comments);
      expect(tree.errors).toStrictEqual(json.errors);
      expect(tree.module).toStrictEqual(json.module);
    }
  });

  it("names the package and an install line when a peer is missing", () => {
    let caught: unknown;
    try {
      loadSync("permdock-peer-that-is-not-installed", "reading source files");
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(CliError);
    expect(caught).toMatchObject({
      code: "dependency_missing",
      message: expect.stringContaining(
        "reading source files needs the optional peer permdock-peer-that-is-not-installed",
      ),
    });
  });
});
