"use client";

import type { ErrorInfo } from "next/error.js";
import type { ComponentType, ReactNode } from "react";

import { useRouter } from "#next/navigation";
import * as nextError from "next/error.js";
import {
  createContext,
  startTransition,
  useContext,
  useEffect,
  useRef,
} from "react";

import type { PermissionBoundaryState } from "../client/boundary.ts";
import type { RefreshTrigger } from "../client/refresh-on.ts";
import type { AuthzSync } from "./authz-sync.ts";

import { boundaryDigest, boundaryFallback } from "../client/boundary.ts";
import { PermDockStoreContext } from "../react/context.ts";
import { authzSync, whenVisible } from "./authz-sync.ts";

export type { PermissionBoundaryState } from "../client/boundary.ts";

/** A fallback node, or a function of what was refused. */
export type PermissionBoundaryFallback =
  | ReactNode
  | ((state: PermissionBoundaryState) => ReactNode);

export type PermissionBoundaryProps = {
  /** Rendered in place of the children when one throws `PermDockDeniedError`. */
  readonly denied?: PermissionBoundaryFallback;
  /**
   * Rendered when a child throws `PermDockApprovalRequiredError`; defaults to
   * `denied`.
   */
  readonly approval?: PermissionBoundaryFallback;
};

// SAFETY: Node ESM loads next/error.js as CommonJS, where catchError is a getter only the default export (module.exports) carries; bundlers expose the named export.
const catchError: typeof nextError.catchError =
  nextError.catchError ??
  (nextError.default as unknown as typeof nextError).catchError;

const BoundaryContext = createContext<PermissionBoundaryState | null>(null);

function PermissionFallback(
  props: PermissionBoundaryProps,
  info: ErrorInfo,
): ReactNode {
  const parsed = boundaryDigest(info.error);
  if (parsed === null) {
    // Not a PermDock error: let the next boundary up handle it.
    throw info.error;
  }
  const fallback = boundaryFallback(parsed, props);
  const state: PermissionBoundaryState = { ...parsed, retry: info.retry };
  return (
    <BoundaryContext.Provider value={state}>
      {typeof fallback === "function" ? fallback(state) : (fallback ?? null)}
    </BoundaryContext.Provider>
  );
}

/**
 * A component-level boundary for PermDock errors thrown below it, in a Server
 * Component or a Client Component. Other errors, `forbidden()`, `notFound()`
 * and `redirect()` pass through.
 */
export const PermissionBoundary: ComponentType<
  PermissionBoundaryProps & { readonly children?: ReactNode }
> = catchError(PermissionFallback);

/** Inside a `PermissionBoundary` fallback: what was refused, and `retry()`. */
export function usePermissionBoundary(): PermissionBoundaryState | null {
  return useContext(BoundaryContext);
}

export type AuthzSyncOptions = {
  /**
   * Triggers that say the caller's access may have changed, such as
   * `eventSourceRefresh(url)` or the `trigger` of `authzChangeRefresh()`. Read
   * when the hook subscribes; keep the array at module scope.
   */
  readonly on?: readonly RefreshTrigger[];
  /**
   * `'router'` (default) refreshes the store, then calls `router.refresh()` in
   * a transition, so Server Components and the private snapshot loader render
   * again. `'store'` refreshes the store only.
   */
  readonly refresh?: "router" | "store";
  /**
   * Reads the caller's current authorization version, for example from a Route
   * Handler. The hook compares it with the snapshot's `authzVersion` when it
   * subscribes again after React hid its route and when the tab becomes
   * visible, and syncs when they differ or the read fails. Without it the hook
   * syncs at each of those two moments.
   */
  readonly version?: () => number | undefined | Promise<number | undefined>;
};

/**
 * Keeps server-rendered gates current after a role change. A trigger in `on`
 * refreshes the store and then the router, once for a burst of events. Next.js
 * hides a route it keeps with `<Activity>`, which disconnects every effect, so
 * the hook also catches up when it subscribes again and when the tab becomes
 * visible. Mount it in a Client Component; below a `PermDockProvider` it
 * refreshes that provider's store first, and without one it refreshes the
 * router only. A sync is a hint: Server Actions and RLS decide on every call.
 */
export function useAuthzSync(options: AuthzSyncOptions = {}): void {
  const router = useRouter();
  // Read straight from the context: the hooks of `permdock/react` would pull
  // the client store into this entry.
  const store = useContext(PermDockStoreContext);
  const latest = useRef({ options, router, store });
  useEffect(() => {
    latest.current = { options, router, store };
  });
  // The sync outlives an effect cleanup: Strict Mode and `<Activity>` run the
  // effect again on the same refs, and the second run must find the first's
  // subscription.
  const sync = useRef<AuthzSync | undefined>(undefined);
  useEffect(() => {
    const created =
      sync.current ??
      authzSync({
        triggers: () => latest.current.options.on ?? [],
        visibility: whenVisible,
        refreshStore: () =>
          latest.current.store?.get().refresh() ?? Promise.resolve(),
        refreshRouter: () => {
          if (latest.current.options.refresh === "store") {
            return;
          }
          startTransition(() => {
            latest.current.router.refresh();
          });
        },
        knownVersion: () => latest.current.store?.snapshot().authzVersion,
        currentVersion: () => latest.current.options.version?.(),
      });
    sync.current = created;
    return created.attach();
  }, []);
}
