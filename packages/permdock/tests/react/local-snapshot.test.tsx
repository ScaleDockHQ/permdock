import { createElement, use } from "react";
import { renderToString } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

import type { LocalSnapshotData } from "../../src/client/local.ts";
import type { ClientStore } from "../../src/client/store.ts";
import type { Membership, Principal } from "../../src/core/subject.ts";

import { allow } from "../../src/core/grant-builders.ts";
import { localSnapshotManifest } from "../../src/core/local-manifest.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { PermDockStoreContext } from "../../src/react/context.ts";
import { localSnapshot, PermDockProvider } from "../../src/react/index.ts";

const permissions = definePermissions({
  world: resource({
    id: "id",
    actions: ["play", "update"],
    relations: { self: { field: "id", memberOf: "world" } },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { world: { key: "id" } },
  subject: (user: Principal | null) => user,
  roles: [
    role("owner", [allow([permissions.world.play, permissions.world.update])], {
      on: "world",
    }),
    role("player", [allow(permissions.world.play)], { on: "world" }),
  ],
});

const manifest = localSnapshotManifest(policy);
const member = (id: string, name: string): Membership => ({
  scope: "world",
  id,
  roles: [name],
});

describe("localSnapshot in permdock/react", () => {
  it("switches tenant without a read and follows a removal", async () => {
    let memberships = [member("w1", "player"), member("w2", "owner")];
    const read = vi.fn<() => LocalSnapshotData>(() => ({
      principal: { id: "ann", tenant: "w1", memberships },
    }));
    const source = localSnapshot({ manifest, read, tenants: "all" });
    const held: { store: ClientStore | undefined } = { store: undefined };
    function Capture(): null {
      held.store = use(PermDockStoreContext) ?? undefined;
      return null;
    }
    const snapshot = await source.get();
    renderToString(
      createElement(PermDockProvider, {
        snapshot,
        fetchSnapshot: async () => source.get(),
        endpoint: false,
        children: createElement(Capture),
      }),
    );
    const { store } = held;
    if (store === undefined) {
      throw new Error("PermDockProvider provided no store");
    }
    await store.loading();
    const may = (id: string): boolean =>
      store.get().tenant(id).can(permissions.world.update, { id });

    expect([may("w1"), may("w2")]).toStrictEqual([false, true]);
    expect(store.get().can(permissions.world.update, { id: "w2" })).toBe(false);
    await store.get().refresh({ tenant: "w2" });
    expect(store.get().can(permissions.world.update, { id: "w2" })).toBe(true);
    expect(read).toHaveBeenCalledOnce();

    memberships = [member("w1", "player")];
    await store.get().refresh();
    expect(may("w2")).toBe(false);
    expect(read).toHaveBeenCalledTimes(2);
  });
});
