import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import type { AnswerKind } from "../../core/action-answers.ts";

import { isRecord } from "../../core/compact.ts";

/**
 * One action better-supabase checks, as `listActions` from
 * `better-supabase/sql` lists it.
 */
export type BsbAction = {
  readonly kind: "block" | "recordType" | "bucket" | "topic";
  readonly name: string;
  readonly action: string;
  readonly key: string | null;
  readonly source: "config" | "provider" | "default";
  /**
   * The record type grants the action without a key: its entry names an `owner`
   * column or a `check` function, or its team holds the action.
   */
  readonly keyless?: true;
};

export type BsbActions =
  | { readonly kind: "actions"; readonly actions: readonly BsbAction[] }
  /** better-supabase does not resolve from the project. */
  | { readonly kind: "missing" }
  /**
   * It resolves without `listActions` or a config reader, `getConfig` (0.88.0)
   * or `loadConfig` (0.84.0 to 0.87.x).
   */
  | { readonly kind: "old" }
  /** The config reader refused the config. */
  | { readonly kind: "invalid"; readonly message: string };

const KINDS: ReadonlySet<unknown> = new Set([
  "block",
  "recordType",
  "bucket",
  "topic",
]);
const SOURCES: ReadonlySet<unknown> = new Set([
  "config",
  "provider",
  "default",
]);

const ANSWER_KIND: Readonly<Record<BsbAction["kind"], AnswerKind>> = {
  block: "blocks",
  recordType: "recordTypes",
  bucket: "buckets",
  topic: "topics",
};

/** `blocks.audit.read`: the `meta.answers` entry that answers `action`. */
export function answerOf(action: BsbAction): string {
  return `${ANSWER_KIND[action.kind]}.${action.name}.${action.action}`;
}

function isAction(value: unknown): value is BsbAction {
  return (
    isRecord(value) &&
    KINDS.has(value["kind"]) &&
    typeof value["name"] === "string" &&
    typeof value["action"] === "string" &&
    (value["key"] === null || typeof value["key"] === "string") &&
    SOURCES.has(value["source"])
  );
}

type LoadConfig = (cwd: string, explicit?: string) => Promise<unknown>;
type ListActions = (config: unknown) => unknown;

function isFunction<T>(value: unknown): value is T {
  return typeof value === "function";
}

/**
 * Every action the better-supabase config at `path` makes better-supabase
 * check, from the project's own `better-supabase/cli` `getConfig` (0.88.0;
 * `loadConfig` before it) and `better-supabase/sql` `listActions` (0.84.0).
 */
export async function bsbActions(
  cwd: string,
  path: string,
): Promise<BsbActions> {
  let cli: Record<string, unknown>;
  let sql: Record<string, unknown>;
  try {
    const require = createRequire(resolve(cwd, "package.json"));
    // Optional peer: only a project with a better-supabase config reaches it.
    cli = await import(
      pathToFileURL(require.resolve("better-supabase/cli")).href
    );
    // Optional peer: only a project with a better-supabase config reaches it.
    sql = await import(
      pathToFileURL(require.resolve("better-supabase/sql")).href
    );
  } catch {
    return { kind: "missing" };
  }
  const load = cli["getConfig"] ?? cli["loadConfig"];
  const list = sql["listActions"];
  if (!isFunction<LoadConfig>(load) || !isFunction<ListActions>(list)) {
    return { kind: "old" };
  }
  let listed: unknown;
  let config: unknown;
  try {
    config = await load(dirname(path), path);
    listed = list(config);
  } catch (error) {
    return {
      kind: "invalid",
      message: error instanceof Error ? error.message : String(error),
    };
  }
  const actions = Array.isArray(listed) ? listed.filter(isAction) : [];
  return {
    kind: "actions",
    actions: actions.map((action) =>
      action.key === null && grantsWithoutKey(config, action)
        ? { ...action, keyless: true }
        : action,
    ),
  };
}

/**
 * Whether the record type of `action` grants it without a permission key: an
 * entry with `owner` or `check` and no `key`, or an action its `team` lists.
 */
function grantsWithoutKey(config: unknown, action: BsbAction): boolean {
  if (action.kind !== "recordType" || !isRecord(config)) {
    return false;
  }
  const subjects = config["subjects"];
  const subject = isRecord(subjects) ? subjects[action.name] : undefined;
  if (!isRecord(subject)) {
    return false;
  }
  const permissions = subject["permissions"];
  const entry = isRecord(permissions) ? permissions[action.action] : undefined;
  const team = subject["team"];
  const teamActions = isRecord(team) ? team["actions"] : undefined;
  return (
    (isRecord(entry) &&
      (typeof entry["owner"] === "string" ||
        typeof entry["check"] === "string")) ||
    (Array.isArray(teamActions) && teamActions.includes(action.action))
  );
}
