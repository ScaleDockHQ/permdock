import type { RefreshTrigger } from "../client/refresh-on.ts";

/** Events within this window fold into one sync, like `refreshOn`. */
const FOLD_MS = 250;

export type AuthzSyncInput = {
  /** Read each time the sync subscribes. */
  readonly triggers: () => readonly RefreshTrigger[];
  /** Fires when the tab becomes visible again. */
  readonly visibility: RefreshTrigger;
  readonly refreshStore: () => Promise<void>;
  /** Absent for `refresh: 'store'`. */
  readonly refreshRouter?: () => void;
  /** The `authzVersion` of the snapshot the store holds. */
  readonly knownVersion: () => number | undefined;
  /** The caller's current authorization version, when the app can read it. */
  readonly currentVersion?: () =>
    | number
    | undefined
    | Promise<number | undefined>;
};

export type AuthzSync = {
  /**
   * Subscribes and returns the detach. A detach takes effect after 250 ms, so a
   * remount that attaches again within that time keeps the subscription and
   * misses nothing. An attach after a real gap catches up once.
   */
  readonly attach: () => () => void;
};

/**
 * The state behind `useAuthzSync`: it folds events into one sync, runs the
 * store refresh before the router refresh, and catches up after a time in which
 * nothing was subscribed.
 */
export function authzSync(input: AuthzSyncInput): AuthzSync {
  let offs: (() => void)[] | undefined;
  let detaching: ReturnType<typeof setTimeout> | undefined;
  let folding: ReturnType<typeof setTimeout> | undefined;
  let running = false;
  let again = false;
  let attached = false;

  // A store without an endpoint resolves at once, and a failed refresh keeps
  // the old snapshot: the router refresh brings the server's.
  const run = async (): Promise<void> => {
    again = false;
    await input.refreshStore().catch(() => undefined);
    input.refreshRouter?.();
    if (again) {
      await run();
    }
  };

  const sync = (): void => {
    if (running) {
      again = true;
      return;
    }
    running = true;
    run()
      .finally(() => {
        running = false;
      })
      .catch(() => undefined);
  };

  const fire = (): void => {
    folding ??= setTimeout(() => {
      folding = undefined;
      sync();
    }, FOLD_MS);
  };

  const catchUp = (): void => {
    const read = input.currentVersion;
    if (read === undefined) {
      sync();
      return;
    }
    Promise.resolve()
      .then(read)
      .then(
        (current) => {
          if (current === undefined || current !== input.knownVersion()) {
            sync();
          }
        },
        () => {
          sync();
        },
      );
  };

  const subscribe = (): void => {
    offs = [
      ...input.triggers().map((trigger) => trigger(fire)),
      input.visibility(catchUp),
    ];
  };

  const unsubscribe = (): void => {
    for (const off of offs ?? []) {
      off();
    }
    offs = undefined;
  };

  return {
    attach(): () => void {
      if (detaching !== undefined) {
        clearTimeout(detaching);
        detaching = undefined;
      }
      if (offs === undefined) {
        subscribe();
        if (attached) {
          catchUp();
        }
        attached = true;
      }
      return (): void => {
        detaching ??= setTimeout(() => {
          detaching = undefined;
          unsubscribe();
        }, FOLD_MS);
      };
    },
  };
}

/**
 * Fires when the document becomes visible again. Written here, not imported
 * from the client store's triggers, so `permdock/next/client` stays small.
 * Without a `document` it never fires.
 */
export const whenVisible: RefreshTrigger = (refresh) => {
  const doc: unknown = Reflect.get(globalThis, "document");
  if (!isDocument(doc)) {
    return () => undefined;
  }
  const listener = (): void => {
    if (doc.visibilityState === "visible") {
      refresh();
    }
  };
  doc.addEventListener("visibilitychange", listener);
  return () => {
    doc.removeEventListener("visibilitychange", listener);
  };
};

type VisibleDocument = {
  readonly visibilityState?: unknown;
  readonly addEventListener: (type: string, listener: () => void) => void;
  readonly removeEventListener: (type: string, listener: () => void) => void;
};

function isDocument(value: unknown): value is VisibleDocument {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof Reflect.get(value, "addEventListener") === "function" &&
    typeof Reflect.get(value, "removeEventListener") === "function"
  );
}
