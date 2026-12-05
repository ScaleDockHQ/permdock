import type { Root } from "react-dom/client";

import { act, Activity, createElement, StrictMode } from "react";
import { createRoot } from "react-dom/client";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

import type { RefreshTrigger } from "../../src/client/refresh-on.ts";

import { getPermDockSync } from "../../src/core/permdock.ts";
import { useAuthzSync } from "../../src/next/client.tsx";
import { PermDockProvider } from "../../src/react/provider.tsx";
import { memberUser, policy } from "../fixtures/quick-start.ts";

const refresh = vi.hoisted(() => vi.fn<() => void>());

vi.mock(import("next/navigation.js"), async (original) => ({
  ...(await original()),
  // SAFETY: the hook reads `refresh` only.
  useRouter: (() => ({ refresh })) as never,
}));

const listeners = new Set<() => void>();
const trigger: RefreshTrigger = (fire) => {
  listeners.add(fire);
  return () => {
    listeners.delete(fire);
  };
};
const on = [trigger];

function Sync(): null {
  useAuthzSync({ on });
  return null;
}

function snapshot() {
  // SAFETY: memberUser is the quick-start policy's own user fixture; only the generic is erased.
  const value = getPermDockSync(policy as never, memberUser).snapshot();
  if (value instanceof Promise) {
    throw new TypeError("expected a JSON snapshot");
  }
  return value;
}

function tree(mode: "visible" | "hidden") {
  // `children` goes in the props: both components require it there.
  const sync = createElement(Activity, { mode, children: createElement(Sync) });
  return createElement(
    StrictMode,
    null,
    createElement(PermDockProvider, {
      snapshot: snapshot(),
      endpoint: false,
      children: sync,
    }),
  );
}

async function advance(ms: number): Promise<void> {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

describe(useAuthzSync, () => {
  beforeAll(() => {
    // SAFETY: React reads this global flag to allow act() outside a test renderer.
    (
      globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }
    ).IS_REACT_ACT_ENVIRONMENT = true;
  });

  let root: Root | undefined;
  let host: HTMLElement | undefined;

  beforeEach(() => {
    vi.useFakeTimers();
    host = document.createElement("div");
    document.body.append(host);
    root = createRoot(host);
  });

  afterEach(() => {
    act(() => {
      root?.unmount();
    });
    host?.remove();
    vi.useRealTimers();
    refresh.mockReset();
    listeners.clear();
  });

  it("subscribes once under Strict Mode and refreshes the router once per event", async () => {
    act(() => {
      root?.render(tree("visible"));
    });
    await advance(1000);
    expect(listeners.size).toBe(1);
    expect(refresh).not.toHaveBeenCalled();
    for (const fire of listeners) {
      fire();
    }
    await advance(300);
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("catches up when Activity shows a route that missed an event while hidden", async () => {
    act(() => {
      root?.render(tree("visible"));
    });
    await advance(300);
    act(() => {
      root?.render(tree("hidden"));
    });
    await advance(300);
    expect(listeners.size).toBe(0);
    expect(refresh).not.toHaveBeenCalled();
    act(() => {
      root?.render(tree("visible"));
    });
    await advance(300);
    expect(listeners.size).toBe(1);
    expect(refresh).toHaveBeenCalledTimes(1);
  });
});
