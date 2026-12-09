import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { env, stderr, stdout } from "node:process";

/** The trimmed output of a git command, or "" when it fails. */
function git(args: readonly string[]): string {
  try {
    return execFileSync("git", args, {
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return "";
  }
}

/**
 * Installs the lefthook hooks. `lefthook install` fails when `core.hooksPath`
 * is set, as an editor that manages git hooks does, and that would fail every
 * `pnpm install` and worktree setup. With a custom hooks path the folder
 * belongs to that tool, so this leaves it alone and says how to run lefthook.
 */
function installHooks(): void {
  const hooksPath = git(["config", "--get", "core.hooksPath"]);
  if (hooksPath === "") {
    execFileSync("lefthook", ["install"], { stdio: "inherit" });
    return;
  }
  const preCommit = resolve(
    git(["rev-parse", "--show-toplevel"]),
    hooksPath,
    "pre-commit",
  );
  if (
    existsSync(preCommit) &&
    readFileSync(preCommit, "utf-8").includes("lefthook")
  ) {
    stdout.write(
      `Git hooks come from core.hooksPath (${hooksPath}), and its pre-commit hook already runs lefthook.\n`,
    );
    return;
  }
  stderr.write(
    `core.hooksPath is set to ${hooksPath}, so lefthook did not install its git hooks. ` +
      "Run `git config --unset core.hooksPath` and `pnpm exec lefthook install` to use them.\n",
  );
}

// CI and Vercel builds never commit, so they skip the git hooks.
if (
  !Object.hasOwn(env, "CI") &&
  !Object.hasOwn(env, "VERCEL") &&
  git(["rev-parse", "--is-inside-work-tree"]) === "true"
) {
  installHooks();
}
