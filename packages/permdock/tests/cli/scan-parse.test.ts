import path from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";

import { scanSources } from "../../src/cli/scan.ts";
import { project, removeProjects } from "./doctor-kit.ts";

const parses = vi.hoisted(() => new Map<string, number>());

vi.mock(import("../../src/cli/core/optional.ts"), async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    parseTree: (file: string, source: string) => {
      const name = file.slice(file.lastIndexOf("/") + 1);
      parses.set(name, (parses.get(name) ?? 0) + 1);
      if (file.endsWith("throws.ts")) {
        throw new Error("parser crashed");
      }
      if (file.endsWith("throws-value.ts")) {
        const thrown: unknown = "native failure";
        throw thrown;
      }
      const result = actual.parseTree(file, source);
      if (!file.endsWith("unlabelled.ts")) {
        return result;
      }
      const errors = [
        {
          severity: "Error" as const,
          message: "unexpected token",
          labels: [],
          helpMessage: null,
          codeframe: null,
        },
      ];
      return new Proxy(result, {
        get: (target, key) =>
          key === "errors" ? errors : Reflect.get(target, key),
      });
    },
  };
});

describe("scan parse", () => {
  afterAll(removeProjects);

  describe("scanSources parses", () => {
    it("parses every file once, also the one that defines the tree", () => {
      const files = {
        "a-usage.ts":
          "import { tree } from './z-definition';\ncan(tree.post.read);",
        "z-definition.ts":
          "export const tree = definePermissions({ post: resource(Post, crud()) });",
      };
      const cwd = project(files);
      parses.clear();
      const result = scanSources(
        cwd,
        Object.keys(files).map((file) => path.join(cwd, file)),
        new Set(["post.read"]),
      );
      expect(Object.keys(result.usages)).toStrictEqual(["post.read"]);
      expect(Object.fromEntries(parses)).toStrictEqual({
        "a-usage.ts": 1,
        "z-definition.ts": 1,
      });
    });

    it("reports syntax errors in file order when a defining file has one", () => {
      const files = {
        "a-broken.ts": "const = ;",
        "b-definition.ts": "export const tree = definePermissions({ ;",
      };
      const cwd = project(files);
      const result = scanSources(
        cwd,
        Object.keys(files).map((file) => path.join(cwd, file)),
        new Set(),
      );
      expect(result.unparsed.map((item) => item.file)).toStrictEqual([
        "a-broken.ts",
        "b-definition.ts",
      ]);
    });
  });

  describe("scanSources parse failures", () => {
    it("reports a file the parser throws on and keeps scanning the rest", () => {
      const files = {
        "throws.ts": "export const a = 1;",
        "throws-value.ts": "export const b = 1;",
        "unlabelled.ts": "const = ;",
        "ok.ts": "can(permissions.post.read);",
      };
      const cwd = project(files);
      const result = scanSources(
        cwd,
        Object.keys(files).map((file) => path.join(cwd, file)),
        new Set(["post.read"]),
      );
      expect(result.unparsed).toStrictEqual([
        { file: "throws.ts", line: 1, message: "parser crashed" },
        { file: "throws-value.ts", line: 1, message: "native failure" },
        { file: "unlabelled.ts", line: 1, message: "unexpected token" },
      ]);
      expect(Object.keys(result.usages)).toStrictEqual(["post.read"]);
    });
  });
});
