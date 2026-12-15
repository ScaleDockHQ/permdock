import { existsSync } from "node:fs";
import { resolve } from "node:path";

import type { Leaf } from "../core/command.ts";

import { defineLeaf } from "../core/command.ts";
import { configError, missingInput } from "../core/errors.ts";
import { applyFiles, fileSummary } from "../core/files.ts";
import {
  checkFlag,
  failOnFlag,
  given,
  outFlag,
  permissionsFlag,
  policyFlag,
} from "../core/flags.ts";
import { driftOf } from "../core/output-files.ts";
import { readJsonFile } from "../files.ts";
import {
  asPermissionTree,
  loadModule,
  pickNamed,
  requirePolicy,
} from "../project/load.ts";

const namespaceFlag = {
  namespace: {
    type: "string",
    description: "Cedar namespace of the schema (default none)",
    valueHint: "name",
  },
} as const;

export const schema: Leaf = defineLeaf({
  flags: { ...permissionsFlag, ...namespaceFlag, ...outFlag, ...checkFlag },
  async run(ctx, { flags }) {
    // Lazy: the implementation loads only when this command runs, not for --help.
    const { cedarSchema, checkNamespace } = await import("../cedar/schema.ts");
    const from = given(flags.permissions) ?? ctx.config.permissions;
    if (from === undefined) {
      throw missingInput("cedar schema", ["--permissions"]);
    }
    const file = resolve(ctx.cwd, from);
    if (!existsSync(file)) {
      throw configError(`PermDock CLI: module not found: ${from}`);
    }
    const tree = asPermissionTree(
      pickNamed(await loadModule(file), ["permissions"]),
    );
    const built = cedarSchema(tree, checkNamespace(flags.namespace ?? ""));
    const text = `${JSON.stringify(built.schema, null, 2)}\n`;
    const out = given(flags.out === "-" ? "" : flags.out);
    if (out === undefined) {
      if (flags.check) {
        throw missingInput(
          "cedar schema --check",
          ["--out"],
          "the file to compare",
        );
      }
      return { code: 0, output: text, data: built };
    }
    const note =
      built.leftOut.length === 0
        ? ""
        : `\nleft out, no Cedar type: ${built.leftOut.join(", ")}`;
    if (flags.check) {
      const drift = driftOf(ctx.cwd, [
        { part: "cedar schema", rel: out, text },
      ]);
      return {
        code: drift.length === 0 ? 0 : 1,
        output: drift.length === 0 ? `${out} is up to date` : drift.join("\n"),
        data: { out, stale: drift.length > 0, leftOut: built.leftOut },
      };
    }
    const files = applyFiles(ctx.cwd, [{ path: out, text }]);
    return {
      code: 0,
      output: `${fileSummary(files, false)}${note}`,
      data: { files, leftOut: built.leftOut },
    };
  },
});

export const check: Leaf = defineLeaf({
  flags: {
    cedar: {
      type: "string",
      description: "Cedar policy set in the JSON format",
      valueHint: "policies.json",
    },
    ...policyFlag,
    ...namespaceFlag,
    ...failOnFlag,
  },
  async run(ctx, { flags }) {
    const cedar = given(flags.cedar);
    if (cedar === undefined) {
      throw missingInput("cedar check", ["--cedar"]);
    }
    const file = resolve(ctx.cwd, cedar);
    if (!existsSync(file)) {
      throw configError(`PermDock CLI: file not found: ${cedar}`);
    }
    // Lazy: the implementation loads only when this command runs, not for --help.
    const [{ runCedarCheck }, { checkNamespace }] = await Promise.all([
      import("../cedar/check.ts"),
      import("../cedar/schema.ts"),
    ]);
    let document: unknown;
    try {
      document = readJsonFile(file);
    } catch {
      throw configError(
        `PermDock CLI: ${cedar} is not JSON; write it with cedar translate-policy --direction cedar-to-json`,
      );
    }
    return runCedarCheck({
      policy: await requirePolicy(
        ctx.cwd,
        given(flags.policy) ?? ctx.config.policy,
        "set policy in permdock.config.ts or pass --policy",
      ),
      document,
      file: cedar,
      namespace: checkNamespace(flags.namespace ?? ""),
      strict: flags["fail-on"] === "warning",
    });
  },
});
