import type { LocalSnapshotManifest, SnapshotSource } from "permdock/react";

import { localSnapshot } from "permdock/react";

import manifest from "./permdock-manifest.json";
import { bsb } from "./supabase/client.ts";

/**
 * The user's own `world_members` rows, read under row security, evaluated with
 * the manifest of the policy. `tenants: "all"` lists every world, so switching
 * and a check in a second world need no read.
 */
export function worldsSnapshot(userId: string): SnapshotSource {
  return localSnapshot({
    // SAFETY: scripts/manifest.ts writes the file with localSnapshotManifest; a JSON import widens `v: 1` to number.
    manifest: manifest as LocalSnapshotManifest,
    tenants: "all",
    read: async () => {
      const members = await bsb.db.world_members
        .list({ select: ["world_id", "role"], where: { user_id: userId } })
        .orThrow();
      return {
        principal: {
          id: userId,
          memberships: members.map((row) => ({
            scope: "world",
            id: row.world_id,
            roles: [row.role],
          })),
        },
      };
    },
  });
}
