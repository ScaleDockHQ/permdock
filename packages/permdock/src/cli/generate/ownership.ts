import { existsSync, readFileSync, rmSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";

import { isRecord } from "../../core/compact.ts";
import { applyFiles } from "../core/files.ts";
import { hashText } from "./cache.ts";
import { normalizeProjectPath } from "./staged.ts";

export const OWNERSHIP_MANIFEST_VERSION = 1 as const;

export const DEFAULT_OWNERSHIP_MANIFEST_PATH =
  ".permdock/generate-manifest.json";

export type OwnedFileEntry = {
  /** Normalized relative POSIX path from the project root. */
  readonly path: string;
  /** SHA-256 hex digest of the last generated contents. */
  readonly hash: string;
  /** Producing plugin name (owner). */
  readonly plugin: string;
  /** Producing task id within the plugin. */
  readonly task: string;
  /**
   * Whether the file may be pruned when stale. Migrations and scaffolds are
   * never auto-deleted even when `managed` is omitted.
   */
  readonly managed?: boolean;
};

export type OwnershipManifest = {
  readonly schemaVersion: typeof OWNERSHIP_MANIFEST_VERSION;
  readonly files: readonly OwnedFileEntry[];
};

export type StaleOutputStatus = "removable" | "preserved";

export type StaleOutputReason = "stale" | "edited" | "migration" | "scaffold";

export type StaleOutput = {
  readonly path: string;
  readonly plugin: string;
  readonly task: string;
  readonly status: StaleOutputStatus;
  readonly reason: StaleOutputReason;
};

function isOwnedEntry(value: unknown): value is OwnedFileEntry {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value["path"] === "string" &&
    value["path"] !== "" &&
    typeof value["hash"] === "string" &&
    value["hash"] !== "" &&
    typeof value["plugin"] === "string" &&
    value["plugin"] !== "" &&
    typeof value["task"] === "string" &&
    (value["managed"] === undefined || typeof value["managed"] === "boolean")
  );
}

/**
 * Reads the portable ownership manifest at `manifestPath` (relative to `cwd`).
 * Returns `undefined` when absent, malformed, or from an unsupported version.
 */
export function readOwnershipManifest(
  cwd: string,
  manifestPath: string = DEFAULT_OWNERSHIP_MANIFEST_PATH,
): OwnershipManifest | undefined {
  const abs = resolve(cwd, manifestPath);
  if (!existsSync(abs)) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(readFileSync(abs, "utf8"));
    if (
      !isRecord(parsed) ||
      parsed["schemaVersion"] !== OWNERSHIP_MANIFEST_VERSION ||
      !Array.isArray(parsed["files"])
    ) {
      return undefined;
    }
    const files: OwnedFileEntry[] = [];
    for (const item of parsed["files"]) {
      if (!isOwnedEntry(item)) {
        return undefined;
      }
      files.push({
        path: item.path.replaceAll("\\", "/").replace(/^\.\//u, ""),
        hash: item.hash,
        plugin: item.plugin,
        task: item.task,
        ...(item.managed === undefined ? {} : { managed: item.managed }),
      });
    }
    return {
      schemaVersion: OWNERSHIP_MANIFEST_VERSION,
      files: files.toSorted((a, b) => a.path.localeCompare(b.path)),
    };
  } catch {
    return undefined;
  }
}

function isMigrationPath(relPath: string): boolean {
  const normalized = relPath.replaceAll("\\", "/").toLowerCase();
  return (
    normalized.startsWith("migrations/") || normalized.includes("/migrations/")
  );
}

function isScaffoldPath(relPath: string): boolean {
  const normalized = relPath.replaceAll("\\", "/").toLowerCase();
  return (
    normalized.includes("scaffold") ||
    normalized.includes("/seeds/") ||
    normalized.startsWith("seeds/")
  );
}

function classifyStaleEntry(
  cwd: string,
  entry: OwnedFileEntry,
): StaleOutput | undefined {
  const abs = resolve(cwd, entry.path);
  if (!existsSync(abs)) {
    return undefined;
  }
  if (isMigrationPath(entry.path)) {
    return {
      path: entry.path,
      plugin: entry.plugin,
      task: entry.task,
      status: "preserved",
      reason: "migration",
    };
  }
  if (entry.managed === false || isScaffoldPath(entry.path)) {
    return {
      path: entry.path,
      plugin: entry.plugin,
      task: entry.task,
      status: "preserved",
      reason: "scaffold",
    };
  }
  const currentHash = hashText(readFileSync(abs, "utf8"));
  if (currentHash !== entry.hash) {
    return {
      path: entry.path,
      plugin: entry.plugin,
      task: entry.task,
      status: "preserved",
      reason: "edited",
    };
  }
  return {
    path: entry.path,
    plugin: entry.plugin,
    task: entry.task,
    status: "removable",
    reason: "stale",
  };
}

/**
 * Computes the next ownership manifest and any stale outputs for the selected
 * owners. Unselected owners from `previous` are retained untouched during
 * partial `--only` runs.
 */
export function planOwnership(input: {
  readonly cwd: string;
  readonly previous: OwnershipManifest | undefined;
  readonly emitted: readonly {
    readonly path: string;
    readonly contents: string;
    readonly plugin: string;
    readonly task: string;
    readonly managed?: boolean;
  }[];
  readonly selectedOwners: ReadonlySet<string>;
  readonly prune?: boolean;
}): {
  readonly next: OwnershipManifest;
  readonly stale: readonly StaleOutput[];
} {
  const currentByPath = new Map<string, OwnedFileEntry>();
  for (const file of input.emitted) {
    const path = normalizeProjectPath(input.cwd, file.path);
    if (isAbsolute(path)) {
      continue;
    }
    const managed =
      file.managed ?? (!isMigrationPath(path) && !isScaffoldPath(path));
    currentByPath.set(path, {
      path,
      hash: hashText(file.contents),
      plugin: file.plugin,
      task: file.task,
      ...(managed ? {} : { managed: false }),
    });
  }

  const merged = new Map<string, OwnedFileEntry>(currentByPath);
  const stale: StaleOutput[] = [];

  for (const entry of input.previous?.files ?? []) {
    if (currentByPath.has(entry.path)) {
      continue;
    }
    if (!input.selectedOwners.has(entry.plugin)) {
      // Partial `--only` run: retain unselected owners untouched.
      merged.set(entry.path, entry);
      continue;
    }
    const classified = classifyStaleEntry(input.cwd, entry);
    if (classified === undefined) {
      // Already absent on disk; drop from manifest.
      continue;
    }
    stale.push(classified);
    // Keep entry in manifest when it was not removed (preserved or not pruning).
    if (classified.status !== "removable" || input.prune !== true) {
      merged.set(entry.path, entry);
    }
  }

  return {
    next: {
      schemaVersion: OWNERSHIP_MANIFEST_VERSION,
      files: [...merged.values()].toSorted((a, b) =>
        a.path.localeCompare(b.path),
      ),
    },
    stale: stale.toSorted((a, b) => a.path.localeCompare(b.path)),
  };
}

/**
 * Removes only stale outputs that were verified as `status: "removable"` (hash
 * matches the manifest, not a migration, not a scaffold, owned by a selected
 * plugin). Never touches preserved or unmanaged files.
 */
export function pruneStaleOutputs(
  cwd: string,
  stale: readonly StaleOutput[],
): readonly string[] {
  const removed: string[] = [];
  for (const item of stale) {
    if (item.status !== "removable") {
      continue;
    }
    const abs = resolve(cwd, item.path);
    if (existsSync(abs)) {
      rmSync(abs, { force: true });
      removed.push(item.path);
    }
  }
  return removed;
}

/** Atomically writes the portable versioned ownership manifest. */
export function writeOwnershipManifest(
  cwd: string,
  manifest: OwnershipManifest,
  manifestPath: string = DEFAULT_OWNERSHIP_MANIFEST_PATH,
): void {
  const text = `${JSON.stringify(manifest, null, 2)}\n`;
  applyFiles(cwd, [{ path: manifestPath, text }]);
}
