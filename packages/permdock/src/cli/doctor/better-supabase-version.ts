import { createRequire } from "node:module";
import { join } from "node:path";

import { isRecord } from "../../core/compact.ts";

/**
 * The first better-supabase release in which every block action reads its key
 * from `blocks.<name>.permissions`, then the provider's `actionKeys`, then the
 * block's own key (better-supabase #1293). Before it, 48 checks in 22 blocks
 * skipped `actionKeys`, so removing a config entry that repeats the provider's
 * key changed the key their SQL checks.
 */
export const BLOCK_KEYS_FROM_PROVIDER = "0.103.0";

/**
 * Blocks whose subject registry ignored the provider's `actionKeys` before
 * `SUBJECT_REGISTRY_KEYS_FROM_PROVIDER`, so their `blocks.<name>.permissions`
 * entries decided the key even when they repeated the provider's.
 */
export const SUBJECT_REGISTRY_BLOCKS: ReadonlySet<string> = new Set([
  "approvals",
  "custom-fields",
  "pipelines",
  "relations",
  "subjects",
]);

/**
 * The first better-supabase release whose subject registry reads the provider's
 * `actionKeys` for `SUBJECT_REGISTRY_BLOCKS` and for the record types a block
 * registers (better-supabase #1307 and #1315). Before it PD094 never tells an
 * app to remove a repeated key of those blocks.
 */
export const SUBJECT_REGISTRY_KEYS_FROM_PROVIDER = "0.104.0";

/** The better-supabase version the app at `cwd` installs, if any. */
export function installedBetterSupabase(cwd: string): string | undefined {
  try {
    const manifest: unknown = createRequire(join(cwd, "package.json"))(
      "better-supabase/package.json",
    );
    return isRecord(manifest) && typeof manifest["version"] === "string"
      ? manifest["version"]
      : undefined;
  } catch {
    return undefined;
  }
}

function parts(version: string): readonly [number, number, number] | undefined {
  const match = /^(\d+)\.(\d+)\.(\d+)(-.+)?$/u.exec(version);
  if (match === null) {
    return undefined;
  }
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

/**
 * Whether `version` is `floor` or later. A prerelease counts as before its
 * release, and a version that is not `x.y.z` counts as before every release.
 */
export function atLeast(version: string | undefined, floor: string): boolean {
  const have = version === undefined ? undefined : parts(version);
  const need = parts(floor);
  if (have === undefined || need === undefined || version === undefined) {
    return false;
  }
  for (const index of [0, 1, 2] as const) {
    if (have[index] !== need[index]) {
      return have[index] > need[index];
    }
  }
  return !version.includes("-");
}
