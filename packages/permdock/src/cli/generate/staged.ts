import { existsSync, readFileSync } from "node:fs";
import { isAbsolute, normalize, relative, resolve } from "node:path";

import type { StagedFiles } from "./plugin.ts";

import { CliError } from "../core/errors.ts";

/**
 * Normalizes a project-relative path to POSIX forward slashes without leading
 * `./`.
 */
export function normalizeProjectPath(cwd: string, filePath: string): string {
  const resolved = resolve(cwd, filePath);
  const rel = relative(cwd, resolved);
  if (
    isAbsolute(filePath) &&
    (rel === "" ||
      rel === ".." ||
      rel.startsWith("../") ||
      rel.startsWith("..\\") ||
      isAbsolute(rel))
  ) {
    return resolved.replaceAll("\\", "/");
  }
  return normalize(rel).replaceAll("\\", "/").replace(/^\.\//u, "");
}

/**
 * Ensures relative output paths stay inside `cwd` and returns the normalized
 * POSIX path. Explicit absolute paths (such as `--out /tmp/...`) are allowed;
 * empty paths and relative `..` traversals are rejected before anything is
 * written.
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
  const outside =
    rel === "" ||
    rel === ".." ||
    rel.startsWith("../") ||
    rel.startsWith("..\\") ||
    isAbsolute(rel);
  if (outside) {
    if (isAbsolute(filePath)) {
      return resolved.replaceAll("\\", "/");
    }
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
