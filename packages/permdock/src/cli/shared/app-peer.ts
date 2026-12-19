import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

import { isRecord } from "../../core/compact.ts";

/** Where an optional peer resolved from. */
export type AppPeerResolutionSource = "app" | "better-supabase";

export type AppPeerResolution = {
  readonly path: string;
  readonly source: AppPeerResolutionSource;
  readonly version?: string;
};

/** Pinned versions for optional Supabase SQL tools doctor and shadow checks use. */
export const SUPABASE_SQL_TOOL_PINS = {
  "@supabase/pg-parser": "0.1.7",
  "@supabase/pg-topo": "1.0.0-alpha.10",
  "@supabase/pg-delta": "1.0.0-alpha.66",
} as const;

export type SupabaseSqlToolName = keyof typeof SUPABASE_SQL_TOOL_PINS;

export type SupabaseSqlToolInfo = {
  readonly name: SupabaseSqlToolName;
  readonly installed: boolean;
  readonly version?: string;
  readonly source?: AppPeerResolutionSource;
  readonly path?: string;
  readonly pin: string;
  readonly installHint: string;
};

/**
 * Reads `version` from the nearest `package.json` above `entry` matching
 * `name`. Works even when a package does not export `./package.json`.
 */
export function packageVersionFromEntry(
  entry: string,
  name: string,
): string | undefined {
  let dir = dirname(entry);
  for (;;) {
    try {
      const manifest: unknown = JSON.parse(
        readFileSync(join(dir, "package.json"), "utf8"),
      );
      if (
        isRecord(manifest) &&
        manifest["name"] === name &&
        typeof manifest["version"] === "string"
      ) {
        return manifest["version"];
      }
    } catch {
      // No package.json here: keep looking upward.
    }
    const parent = dirname(dir);
    if (parent === dir) {
      return undefined;
    }
    dir = parent;
  }
}

function findInstalledInAncestors(
  startDir: string,
  name: string,
): string | undefined {
  const parts = name.split("/");
  let dir = startDir;
  for (;;) {
    if (existsSync(join(dir, "node_modules", ...parts))) {
      try {
        return createRequire(join(dir, "package.json")).resolve(name);
      } catch {
        return undefined;
      }
    }
    const parent = dirname(dir);
    if (parent === dir) {
      return undefined;
    }
    dir = parent;
  }
}

/**
 * Resolves a package from the app, then from the installed `better-supabase`,
 * returning its entry path, resolution source (`app` or `better-supabase`) and
 * installed version when its `package.json` is reachable.
 */
export function resolvePeerFromApp(
  cwd: string,
  name: string,
): AppPeerResolution | undefined {
  const fromApp = findInstalledInAncestors(cwd, name);
  if (fromApp !== undefined) {
    const version = packageVersionFromEntry(fromApp, name);
    return {
      path: fromApp,
      source: "app",
      ...(version === undefined ? {} : { version }),
    };
  }
  const betterSupabasePkg = findInstalledInAncestors(
    cwd,
    "better-supabase/package.json",
  );
  if (betterSupabasePkg === undefined) {
    return undefined;
  }
  const fromBetterSupabase = findInstalledInAncestors(
    dirname(betterSupabasePkg),
    name,
  );
  if (fromBetterSupabase === undefined) {
    return undefined;
  }
  const version = packageVersionFromEntry(fromBetterSupabase, name);
  return {
    path: fromBetterSupabase,
    source: "better-supabase",
    ...(version === undefined ? {} : { version }),
  };
}

/**
 * Resolves a package from the app, then from the installed `better-supabase`,
 * which pins `@supabase/pg-delta`, `@supabase/pg-topo` and
 * `@supabase/pg-parser` and whose BS709 tells the app to remove its own
 * entries. Under pnpm the app then cannot see them.
 */
export function resolveFromApp(cwd: string, name: string): string | undefined {
  return resolvePeerFromApp(cwd, name)?.path;
}

/**
 * Resolves and imports `name` from the app or `better-supabase`, returning its
 * module together with the resolution source and version.
 */
export async function importPeerFromApp(
  cwd: string,
  name: string,
): Promise<(AppPeerResolution & { readonly module: unknown }) | undefined> {
  const resolved = resolvePeerFromApp(cwd, name);
  if (resolved === undefined) {
    return undefined;
  }
  // An optional peer, resolved from the app or better-supabase rather than from permdock.
  const module: unknown = await import(pathToFileURL(resolved.path).href);
  return { ...resolved, module };
}

/** The module `name` resolves to from the app, or undefined when neither has it. */
export async function importFromApp(
  cwd: string,
  name: string,
): Promise<unknown> {
  return (await importPeerFromApp(cwd, name))?.module;
}

const TOOL_NAMES: readonly SupabaseSqlToolName[] = [
  "@supabase/pg-parser",
  "@supabase/pg-topo",
  "@supabase/pg-delta",
];

/**
 * Inspects `@supabase/pg-parser`, `@supabase/pg-topo` and `@supabase/pg-delta`
 * from `cwd`: installed version, resolution source and pinned install hint.
 */
export function inspectSupabaseSqlTools(
  cwd: string,
): readonly SupabaseSqlToolInfo[] {
  return TOOL_NAMES.map((name) => {
    const pin = SUPABASE_SQL_TOOL_PINS[name];
    const installHint = `pnpm add -D ${name}@${pin}`;
    const resolved = resolvePeerFromApp(cwd, name);
    if (resolved === undefined) {
      return { name, installed: false, pin, installHint };
    }
    return {
      name,
      installed: true,
      ...(resolved.version === undefined ? {} : { version: resolved.version }),
      source: resolved.source,
      path: resolved.path,
      pin,
      installHint,
    };
  });
}

/** One-line summary of the optional Supabase SQL tools for doctor output. */
export function formatSupabaseSqlTools(
  tools: readonly SupabaseSqlToolInfo[],
): string {
  return tools
    .map((tool) =>
      tool.installed
        ? `${tool.name}@${tool.version ?? "unknown"} (${tool.source ?? "app"})`
        : `${tool.name} missing (install: ${tool.installHint})`,
    )
    .join("; ");
}
