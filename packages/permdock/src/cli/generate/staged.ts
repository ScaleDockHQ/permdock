import { existsSync, readFileSync } from "node:fs";
import { isAbsolute, normalize, relative, resolve } from "node:path";

import type { StagedFiles } from "./plugin.ts";

import { CliError } from "../core/errors.ts";

/**
 * Normalizes a project-relative path to POSIX forward slashes without leading
 * `./`.
 */
export function normalizeProjectPath(cwd: string, filePath: string): string {
  const rel = relative(cwd, resolve(cwd, filePath));
  return normalize(rel).replaceAll("\\", "/").replace(/^\.\//u, "");
}

/**
 * Ensures `filePath` stays inside `cwd` and returns its normalized relative
 * POSIX path. Rejects empty paths, absolute paths outside `cwd`, and `..`
 * traversals before anything is written.
 */
export function assertProjectRelativePath(
  cwd: string,
  filePath: string,
  owner: string,
): string {
  if (filePath.trim() === "") {
    throw new CliError("usage", `${owner} planned an empty output path`, {
      code: "config_invalid",
    });
  }
  const resolved = resolve(cwd, filePath);
  const rel = relative(cwd, resolved);
  if (
    rel === "" ||
    rel === ".." ||
    rel.startsWith("../") ||
    rel.startsWith("..\\") ||
    isAbsolute(rel)
  ) {
    throw new CliError(
      "usage",
      `${owner} would write ${filePath} outside the project directory`,
      { code: "config_invalid" },
    );
  }
  return rel.replaceAll("\\", "/");
}

/** Reads a file from `staged` when present, falling back to disk. */
export function readTextWithStaged(
  cwd: string,
  filePath: string,
  staged?: StagedFiles,
): string | undefined {
  if (staged !== undefined) {
    const key = normalizeProjectPath(cwd, filePath);
    const hit = staged.get(key);
    if (hit !== undefined) {
      return hit;
    }
  }
  const abs = resolve(cwd, filePath);
  return existsSync(abs) ? readFileSync(abs, "utf8") : undefined;
}
