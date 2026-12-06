import type { Leaf } from "../core/command.ts";

import { defineLeaf } from "../core/command.ts";
import { CliError } from "../core/errors.ts";
import { dryRunFlag } from "../core/flags.ts";

const CODEMODS: readonly string[] = [
  "config",
  "manager-chain",
  "bsb-access-tags",
  "bsb-action-keys",
];

export const codemod: Leaf = defineLeaf({
  positionals: [
    {
      name: "codemod",
      description:
        "config with --prune, manager-chain, bsb-access-tags or bsb-action-keys",
      required: true,
      complete() {
        return CODEMODS;
      },
    },
    {
      name: "dir",
      description:
        "With manager-chain or bsb-access-tags: the SQL directory (default supabase/schemas)",
      variadic: true,
    },
  ],
  flags: {
    ...dryRunFlag,
    force: {
      type: "boolean",
      description: "Rewrite files with uncommitted changes too",
    },
    prune: {
      type: "boolean",
      description:
        "With config: remove each key set to its default, after proving every generated file stays the same",
    },
    check: {
      type: "boolean",
      description:
        "With config --prune: exit 1 when a key would be removed. With bsb-access-tags: write nothing, exit 1 when a table would move",
    },
  },
  async run(ctx, { flags, args, rest }) {
    if (args["codemod"] === "config") {
      if (!flags.prune) {
        throw new CliError("usage", "codemod config needs --prune", {
          code: "invalid_value",
        });
      }
      // Lazy: the generators load only when the prune runs.
      return (await import("../codemod/prune-config.ts")).runPruneConfig({
        cwd: ctx.cwd,
        check: flags.check,
        dryRun: flags["dry-run"],
        force: flags.force,
        json: ctx.json,
      });
    }
    if (args["codemod"] === "bsb-access-tags") {
      // Lazy: the SQL parser and better-supabase/sql load only when the codemod runs.
      return (await import("../codemod/bsb-access-tags.ts")).runAccessTags({
        cwd: ctx.cwd,
        ...(rest[0] === undefined ? {} : { schemas: rest[0] }),
        dryRun: flags["dry-run"],
        check: flags.check,
        force: flags.force,
        json: ctx.json,
      });
    }
    if (args["codemod"] === "bsb-action-keys") {
      // Lazy: oxc-parser and better-supabase load only when the codemod runs.
      return (await import("../codemod/bsb-action-keys.ts")).runActionKeys({
        cwd: ctx.cwd,
        dryRun: flags["dry-run"],
        force: flags.force,
        json: ctx.json,
      });
    }
    if (args["codemod"] === "manager-chain") {
      // Lazy: the SQL parser loads only when the codemod runs.
      return (await import("../codemod/manager-chain.ts")).runManagerChain({
        cwd: ctx.cwd,
        ...(rest[0] === undefined ? {} : { schemas: rest[0] }),
        dryRun: flags["dry-run"],
        force: flags.force,
        json: ctx.json,
      });
    }
    throw new CliError(
      "usage",
      `unknown codemod '${String(args["codemod"])}'. Supported: ${CODEMODS.join(", ")}.`,
      { code: "invalid_value" },
    );
  },
});
