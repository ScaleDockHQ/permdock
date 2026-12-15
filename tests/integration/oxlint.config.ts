import { defineConfig } from "oxlint";

// @boundaries-ignore the shared lint config lives at the repository root
import { core, ignorePatterns, node, test } from "../../oxlint.config.ts";

export default defineConfig({
  extends: [core, node, test],
  ignorePatterns: [...ignorePatterns, "src/support/prisma/**"],
  overrides: [
    {
      // A functional test never asserts elapsed time: a shared runner has
      // neighbours. Speed belongs in `bench/`, through `bench/timing.ts`.
      files: ["src/**/*.ts"],
      rules: {
        "eslint/no-restricted-properties": [
          "error",
          {
            object: "performance",
            property: "now",
            message:
              "Do not time a functional test. Assert the plan or the calls, or move the speed check to bench/ and use timing() from bench/timing.ts.",
          },
          {
            object: "process",
            property: "hrtime",
            message:
              "Do not time a functional test. Assert the plan or the calls, or move the speed check to bench/ and use timing() from bench/timing.ts.",
          },
        ],
      },
    },
    {
      files: ["src/http/nest.test.ts"],
      rules: {
        // Nest guards and controllers are classes by framework contract (9 findings).
        "eslint/class-methods-use-this": "off",
        // Nest modules are empty decorated classes (2 findings).
        "typescript/no-extraneous-class": "off",
        // A Nest module sits next to its controller and guard (1 finding).
        "eslint/max-classes-per-file": "off",
        // Nest needs the side-effect `reflect-metadata` import (1 finding).
        "import/no-unassigned-import": "off",
        // Nest controllers follow the framework's own style (9 findings).
        "typescript/explicit-member-accessibility": "off",
      },
    },
  ],
});
