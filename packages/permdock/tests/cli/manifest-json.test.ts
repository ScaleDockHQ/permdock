import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { formatManifestJson } from "../../src/cli/manifest-json.ts";

/**
 * `permdock.manifest.json` is checked in and compared byte for byte by
 * `generate --check`, so the writer must print what the repo formatter prints:
 * otherwise `oxfmt` and `generate` rewrite each other's output.
 */

const ROOT = fileURLToPath(new URL("../../../../", import.meta.url));
const OXFMT = `${ROOT}node_modules/.bin/oxfmt`;

function oxfmt(text: string): string {
  const result = spawnSync(OXFMT, ["--stdin-filepath", "manifest.json"], {
    cwd: ROOT,
    input: text,
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error(result.stderr);
  }
  return result.stdout;
}

const EXAMPLE = `${ROOT}apps/examples/supabase/permdock.manifest.json`;

const CASES: Readonly<Record<string, unknown>> = {
  "short object": { a: [1, 2], b: { c: "d" } },
  "long string array": {
    hook: {
      columns: ["user_id", "organization_id", "role", "created_at", "expires"],
    },
  },
  "array that just fits": {
    k: [
      "aaaaaaaaaaaaaaaaaaaaa",
      "bbbbbbbbbbbbbbbbbbbbbbbbb",
      "ccccccccccccccc",
    ],
  },
  "array one past the width": {
    k: [
      "aaaaaaaaaaaaaaaaaaaaa",
      "bbbbbbbbbbbbbbbbbbbbbbbbb",
      "cccccccccccccccc",
    ],
  },
  "objects in an array": {
    list: [
      { a: 1, b: 2 },
      { a: 3, b: 4 },
    ],
    single: [{ a: 1 }, { a: 2 }],
  },
  "arrays in an array": {
    pairs: [
      [1, 2],
      [3, 4],
    ],
  },
  "empty values": { a: {}, b: [], c: null, d: "", e: false },
  "long number array": {
    n: Array.from({ length: 40 }, (_, index) => index * 1013),
  },
  nested: {
    one: {
      two: {
        three: {
          four: "a string long enough to push this object past the width",
        },
      },
    },
  },
};

describe(formatManifestJson, () => {
  it.each(Object.entries(CASES))(
    "prints what oxfmt prints: %s",
    (_name, value) => {
      const text = formatManifestJson(value);
      expect(text).toBe(oxfmt(text));
      expect(text).toBe(oxfmt(`${JSON.stringify(value, null, 2)}\n`));
      expect(JSON.parse(text)).toStrictEqual(value);
    },
  );

  it("prints 30 generated documents as oxfmt does", () => {
    let seed = 7;
    const next = (limit: number): number => {
      seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
      return seed % limit;
    };
    const word = (): string => "abcdefghij".repeat(4).slice(0, 1 + next(24));
    const value = (depth: number): unknown => {
      const kind = depth > 3 ? next(3) : next(6);
      if (kind === 0) {
        return word();
      }
      if (kind === 1) {
        return next(100_000);
      }
      if (kind === 2) {
        return next(2) === 0;
      }
      if (kind === 3) {
        return Array.from({ length: next(6) }, () => value(depth + 1));
      }
      if (kind === 4) {
        return Array.from({ length: next(5) }, () => word());
      }
      return Object.fromEntries(
        Array.from({ length: next(6) }, (_, at) => [
          `${word()}${String(at)}`,
          value(depth + 1),
        ]),
      );
    };
    for (let round = 0; round < 30; round += 1) {
      const document = { root: value(0), other: value(1) };
      const text = formatManifestJson(document);
      expect(text).toBe(oxfmt(text));
      expect(text).toBe(oxfmt(`${JSON.stringify(document, null, 2)}\n`));
    }
  });

  it.runIf(existsSync(EXAMPLE))(
    "prints the supabase example's manifest as oxfmt does",
    () => {
      const value: unknown = JSON.parse(readFileSync(EXAMPLE, "utf8"));
      const text = formatManifestJson(value);
      expect(text).toBe(oxfmt(text));
      // From the formatter's own starting point: two-space JSON.
      expect(text).toBe(oxfmt(`${JSON.stringify(value, null, 2)}\n`));
    },
  );
});
