import type { ReactNode } from "react";
import type { Root } from "react-dom/client";

import { act, createElement, Suspense, use } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it } from "vitest";

import type { Snapshot } from "../../src/core/snapshot-types.ts";

import { createClientStore } from "../../src/client/store.ts";
import { emptySnapshot } from "../../src/core/from-snapshot.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { PermDockStoreContext } from "../../src/react/context.ts";
import { Protected } from "../../src/react/protected.tsx";
import {
  memberUser,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

function memberSnapshot(): Snapshot {
  // SAFETY: memberUser is the quick-start policy's own user fixture; only the generic is erased.
  const snapshot = getPermDockSync(policy as never, memberUser).snapshot();
  if (snapshot instanceof Promise) {
    throw new TypeError("expected JSON snapshot");
  }
  return snapshot;
}

describe("<Protected deferred>", () => {
  beforeAll(() => {
    // SAFETY: React reads this global flag to allow act() outside a test renderer.
    (
      globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }
    ).IS_REACT_ACT_ENVIRONMENT = true;
  });

  let root: Root | undefined;
  afterEach(() => {
    act(() => {
      root?.unmount();
    });
    root = undefined;
  });

  async function mount(node: ReactNode): Promise<HTMLElement> {
    const host = document.createElement("div");
    document.body.append(host);
    const created = createRoot(host);
    root = created;
    await act(async () => {
      created.render(node);
      await new Promise((resolve) => {
        setTimeout(resolve, 30);
      });
    });
    return host;
  }

  function gate(
    store: ReturnType<typeof createClientStore>,
    deferred: boolean,
    children: ReactNode,
  ): ReactNode {
    return createElement(
      PermDockStoreContext,
      { value: store },
      createElement(
        Suspense,
        { fallback: "loading" },
        createElement(Protected, {
          permission: permissions.post.update,
          data: ownPost,
          denied: "denied",
          deferred,
          children,
        }),
      ),
    );
  }

  function Slow(props: { readonly ready: Promise<string> }): string {
    return use(props.ready);
  }

  it("keeps the denied slot while a grant that suspends is still loading", async () => {
    const store = createClientStore({
      snapshot: emptySnapshot(),
      server: false,
    });
    const ready = Promise.withResolvers<string>();
    const view = await mount(
      gate(store, true, createElement(Slow, { ready: ready.promise })),
    );
    expect(view.textContent).toBe("denied");

    await act(async () => {
      store.replace(memberSnapshot());
      await new Promise((resolve) => {
        setTimeout(resolve, 30);
      });
    });
    expect(view.textContent).toBe("denied");

    await act(async () => {
      ready.resolve("granted");
      await ready.promise;
    });
    expect(view.textContent).toBe("granted");
  });

  it("falls back to Suspense without deferred", async () => {
    const store = createClientStore({
      snapshot: emptySnapshot(),
      server: false,
    });
    const ready = Promise.withResolvers<string>();
    const view = await mount(
      gate(store, false, createElement(Slow, { ready: ready.promise })),
    );

    await act(async () => {
      store.replace(memberSnapshot());
      await new Promise((resolve) => {
        setTimeout(resolve, 30);
      });
    });
    expect(view.textContent).toBe("loading");
  });

  it("shows a revoke at once, never the granted content", async () => {
    const store = createClientStore({
      snapshot: memberSnapshot(),
      server: false,
    });
    const view = await mount(gate(store, true, "granted"));
    expect(view.textContent).toBe("granted");

    const seen: string[] = [];
    const observer = new MutationObserver(() => {
      seen.push(view.textContent ?? "");
    });
    observer.observe(view, {
      childList: true,
      subtree: true,
      characterData: true,
    });
    await act(async () => {
      store.replace(emptySnapshot());
      await new Promise((resolve) => {
        setTimeout(resolve, 30);
      });
    });
    observer.disconnect();
    expect(view.textContent).toBe("denied");
    expect(seen).not.toContain("granted");
  });
});
