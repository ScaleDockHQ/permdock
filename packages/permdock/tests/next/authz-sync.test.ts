import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { RefreshTrigger } from "../../src/client/refresh-on.ts";

import { authzSync } from "../../src/next/authz-sync.ts";

/** A trigger the test fires by hand; `fire` reaches only current subscribers. */
function manualTrigger() {
  const listeners = new Set<() => void>();
  const trigger: RefreshTrigger = (refresh) => {
    listeners.add(refresh);
    return () => {
      listeners.delete(refresh);
    };
  };
  return {
    trigger,
    fire: (): void => {
      for (const listener of listeners) {
        listener();
      }
    },
    subscribers: (): number => listeners.size,
  };
}

function harness(
  options: {
    readonly router?: boolean;
    readonly version?: () => number | undefined | Promise<number | undefined>;
    readonly known?: () => number | undefined;
  } = {},
) {
  const calls: string[] = [];
  const event = manualTrigger();
  const visible = manualTrigger();
  let release: (() => void) | undefined;
  const sync = authzSync({
    triggers: () => [event.trigger],
    visibility: visible.trigger,
    refreshStore: () => {
      calls.push("store");
      return new Promise<void>((resolve) => {
        release = resolve;
      });
    },
    ...(options.router === false
      ? {}
      : {
          refreshRouter: () => {
            calls.push("router");
          },
        }),
    knownVersion: options.known ?? (() => 1),
    ...(options.version === undefined
      ? {}
      : { currentVersion: options.version }),
  });
  return {
    calls,
    event,
    visible,
    sync,
    /** Lets the store refresh in flight settle. */
    settle: async (): Promise<void> => {
      release?.();
      release = undefined;
      await vi.advanceTimersByTimeAsync(0);
    },
  };
}

describe(authzSync, () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("refreshes the store, then the router once, for a burst of events", async () => {
    const { calls, event, settle, sync } = harness();
    sync.attach();
    event.fire();
    event.fire();
    event.fire();
    expect(calls).toStrictEqual([]);
    await vi.advanceTimersByTimeAsync(250);
    expect(calls).toStrictEqual(["store"]);
    await settle();
    expect(calls).toStrictEqual(["store", "router"]);
  });

  it("runs one more sync for events that arrive while one is in flight", async () => {
    const { calls, event, settle, sync } = harness();
    sync.attach();
    event.fire();
    await vi.advanceTimersByTimeAsync(250);
    event.fire();
    event.fire();
    await vi.advanceTimersByTimeAsync(250);
    expect(calls).toStrictEqual(["store"]);
    await settle();
    expect(calls).toStrictEqual(["store", "router", "store"]);
    await settle();
    expect(calls).toStrictEqual(["store", "router", "store", "router"]);
  });

  it("still refreshes the router when the store refresh rejects", async () => {
    const calls: string[] = [];
    const event = manualTrigger();
    const sync = authzSync({
      triggers: () => [event.trigger],
      visibility: () => () => undefined,
      refreshStore: () => Promise.reject(new Error("offline")),
      refreshRouter: () => {
        calls.push("router");
      },
      knownVersion: () => 1,
    });
    sync.attach();
    event.fire();
    await vi.advanceTimersByTimeAsync(250);
    expect(calls).toStrictEqual(["router"]);
  });

  it("leaves the router alone without a router refresh", async () => {
    const { calls, event, settle, sync } = harness({ router: false });
    sync.attach();
    event.fire();
    await vi.advanceTimersByTimeAsync(250);
    await settle();
    expect(calls).toStrictEqual(["store"]);
  });

  it("stays subscribed through a remount, so no event is missed and none is replayed", async () => {
    const { calls, event, sync } = harness();
    const detach = sync.attach();
    detach();
    expect(event.subscribers()).toBe(1);
    sync.attach();
    await vi.advanceTimersByTimeAsync(1000);
    expect(event.subscribers()).toBe(1);
    expect(calls).toStrictEqual([]);
  });

  it("catches up once when it subscribes again after a gap", async () => {
    const { calls, event, settle, sync } = harness();
    const detach = sync.attach();
    detach();
    await vi.advanceTimersByTimeAsync(250);
    expect(event.subscribers()).toBe(0);
    event.fire();
    sync.attach();
    await vi.advanceTimersByTimeAsync(0);
    expect(calls).toStrictEqual(["store"]);
    await settle();
    expect(calls).toStrictEqual(["store", "router"]);
    expect(event.subscribers()).toBe(1);
  });

  it("does not sync on the first subscription", async () => {
    const { calls, sync } = harness();
    sync.attach();
    await vi.advanceTimersByTimeAsync(1000);
    expect(calls).toStrictEqual([]);
  });

  it("skips the catch-up when the current version is the snapshot's", async () => {
    const { calls, sync, visible } = harness({ version: () => 1 });
    const detach = sync.attach();
    detach();
    await vi.advanceTimersByTimeAsync(250);
    sync.attach();
    visible.fire();
    await vi.advanceTimersByTimeAsync(1000);
    expect(calls).toStrictEqual([]);
  });

  it("catches up when the current version differs, is unknown or cannot be read", async () => {
    for (const version of [
      () => 2,
      () => undefined,
      () => Promise.reject(new Error("offline")),
    ]) {
      const { calls, sync, visible } = harness({ version });
      sync.attach();
      visible.fire();
      await vi.advanceTimersByTimeAsync(0);
      expect(calls).toStrictEqual(["store"]);
    }
  });

  it("catches up when the tab becomes visible, with no version to compare", async () => {
    const { calls, sync, visible } = harness();
    sync.attach();
    visible.fire();
    await vi.advanceTimersByTimeAsync(0);
    expect(calls).toStrictEqual(["store"]);
  });

  it("still syncs for an event that arrived just before it was torn down", async () => {
    const { calls, event, sync } = harness();
    const detach = sync.attach();
    await vi.advanceTimersByTimeAsync(100);
    detach();
    await vi.advanceTimersByTimeAsync(100);
    event.fire();
    await vi.advanceTimersByTimeAsync(1000);
    expect(event.subscribers()).toBe(0);
    expect(calls).toStrictEqual(["store"]);
  });
});
