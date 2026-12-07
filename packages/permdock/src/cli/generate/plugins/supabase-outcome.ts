import type { NotedFiles } from "../plugin.ts";

import { CliError } from "../../core/errors.ts";
import { noted } from "../plugin.ts";

/**
 * The files and notes of a `runSupabase` outcome run with `emit`, or the error
 * it reports. The files go back to the generate pipeline, which alone writes,
 * so `--check` and `--dry-run` write nothing.
 */
export function outcomeNotes(outcome: {
  readonly code: number;
  readonly output: string;
  readonly files?: readonly {
    readonly path: string;
    readonly contents: string;
  }[];
}): NotedFiles {
  if (outcome.code !== 0) {
    throw new CliError(
      outcome.code === 2 ? "usage" : "failed",
      outcome.output,
      { code: outcome.code === 2 ? "config_invalid" : "check_failed" },
    );
  }
  return noted(
    outcome.files ?? [],
    outcome.output === "" ? [] : outcome.output.split("\n"),
  );
}
