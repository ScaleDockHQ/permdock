import type { RefreshTrigger } from "../client/refresh-on.ts";
import type { LocalSnapshotManifest } from "../core/snapshot-types.ts";
import type {
  RealtimeRefreshChannel,
  RealtimeRefreshClient,
} from "../supabase/client.ts";
import type {
  PowerSyncSnapshotSource,
  PowerSyncWatchable,
} from "./powersync.ts";
import type { AppStateModule, NetInfoModule } from "./subscriptions.ts";

import { isRecord } from "../core/compact.ts";
import { AUTHZ_EVENT, authzUserTopic } from "../supabase/authz-topic.ts";
import { authzVersionQuery, highestVersion } from "./powersync.ts";
import { appStateForeground, netInfoOnline } from "./subscriptions.ts";

// NativeRefreshSession and NativeRefreshSupabase are structural because of
// supabase/supabase-js#2897 and supabase/supabase-js#2949. Replace them with
// the published interfaces.
/** The part of a supabase-js session `nativeRefresh` reads. */
export type NativeRefreshSession = {
  readonly access_token: string;
  readonly user: { readonly id: string };
};

/** The part of a React Native supabase-js client `nativeRefresh` uses. */
export type NativeRefreshSupabase<
  C extends RealtimeRefreshChannel = RealtimeRefreshChannel,
> = RealtimeRefreshClient<C> & {
  readonly auth: {
    readonly getSession: () => Promise<{
      readonly data: { readonly session: NativeRefreshSession | null };
    }>;
    readonly refreshSession: () => Promise<unknown>;
    readonly onAuthStateChange?: (
      callback: (event: string, session: NativeRefreshSession | null) => void,
    ) => {
      readonly data: {
        readonly subscription: { readonly unsubscribe: () => void };
      };
    };
  };
};

/**
 * Structural authorization version source, matching better-supabase's
 * `AuthzVersionSource`.
 */
export type NativeRefreshVersionSource = {
  readonly current: () => Promise<number | undefined>;
  readonly subscribe: (listener: (version: number) => void) => () => void;
};

/** The `PowerSyncDatabase` methods `nativeRefresh` calls. */
export type NativeRefreshDatabase<K> = PowerSyncWatchable & {
  readonly connect: (connector: K) => Promise<void>;
  readonly disconnect: () => Promise<void>;
};

export type NativeRefreshPowerSync<K> = {
  readonly db: NativeRefreshDatabase<K>;
  /** The connector the app connects with; a reconnect fetches a new token. */
  readonly connector: K;
  /**
   * The manifest `permdock generate --only powersync` writes. With its
   * `rows.version`, a synced version above the token's `authz_ver` runs a
   * refresh, which covers a message sent while the app was closed.
   */
  readonly manifest?: LocalSnapshotManifest;
  /**
   * The `powerSyncSource` the provider reads. Its `authzVersion()` answers the
   * synced version for the foreground catch-up, in place of a query built from
   * `manifest`.
   */
  readonly source?: Pick<PowerSyncSnapshotSource, "authzVersion">;
};

export type NativeRefreshOptions<
  C extends RealtimeRefreshChannel = RealtimeRefreshChannel,
  K = unknown,
> = {
  readonly supabase: NativeRefreshSupabase<C>;
  /** The `AppState` export of `react-native`. */
  readonly appState: AppStateModule;
  /**
   * The default export of `@react-native-community/netinfo`. A signal that
   * arrives offline waits for the connection, then runs once.
   */
  readonly netInfo?: NetInfoModule;
  /** Reconnects PowerSync after the session refresh. */
  readonly powersync?: NativeRefreshPowerSync<K>;
  /**
   * Who refreshes the Supabase session and reconnects PowerSync. Default
   * `"permdock"` keeps standalone behaviour. Pass `"external"` when another
   * owner already refreshes the session and reconnects PowerSync, so PermDock
   * only updates its permission view.
   */
  readonly sessionOwner?: "permdock" | "external";
  /**
   * External authorization version source. When supplied, `nativeRefresh`
   * subscribes to it instead of opening a second `authz:<uid>` Realtime channel
   * and reads `current()` for foreground catch-up.
   */
  readonly versionSource?: NativeRefreshVersionSource;
  /**
   * Called on sign-out or account switch after cancelling in-flight work and
   * closing subscriptions, so the app can clear persisted permission state.
   */
  readonly onSignOut?: () => void;
};

/** The `authz_ver` claim of an access token, read without verifying it. */
function tokenVersion(token: string): number | undefined {
  const payload = token.split(".")[1];
  if (payload === undefined) {
    return undefined;
  }
  try {
    const base64 = payload.replaceAll("-", "+").replaceAll("_", "/");
    const claims: unknown = JSON.parse(
      atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, "=")),
    );
    const version = isRecord(claims) ? claims["authz_ver"] : undefined;
    return typeof version === "number" &&
      Number.isSafeInteger(version) &&
      version >= 0
      ? version
      : undefined;
  } catch {
    return undefined;
  }
}

async function currentSession(
  supabase: Pick<NativeRefreshSupabase, "auth">,
): Promise<NativeRefreshSession | null> {
  try {
    return (await supabase.auth.getSession()).data.session;
  } catch {
    return null;
  }
}

/**
 * A `refreshOn` trigger for an Expo app on Supabase: on each message on the
 * user's private `authz:<uid>` topic it refreshes the Supabase session, then
 * reconnects PowerSync so streams that read token claims see the new ones, then
 * refreshes the snapshot. Passes run one at a time; signals during a pass fold
 * into one more. The channel closes in the background and rejoins on
 * foreground, where one catch-up pass runs: a version check with
 * `powersync.source` or `powersync.manifest`, else a full pass. It never
 * imports `@supabase/*` or `@powersync/*`.
 */
export function nativeRefresh<C extends RealtimeRefreshChannel, K = unknown>(
  options: NativeRefreshOptions<C, K>,
): RefreshTrigger {
  const { supabase, powersync, versionSource, onSignOut } = options;
  const ownsSession = options.sessionOwner !== "external";
  const versionRows = powersync?.manifest?.rows?.version;
  const source = powersync?.source;
  return (refresh) => {
    let closed = false;
    let online = true;
    let held = false;
    let running = false;
    let again = false;
    let channel: C | undefined;
    let offVersionSource: (() => void) | undefined;
    let joins = 0;
    let sessionGeneration = 0;
    let activeUserId: string | undefined;
    let watching: AbortController | undefined;

    const pass = async (): Promise<void> => {
      const passGeneration = sessionGeneration;
      if (ownsSession) {
        try {
          await supabase.auth.refreshSession();
          if (closed || passGeneration !== sessionGeneration) {
            return;
          }
          if (powersync !== undefined) {
            await powersync.db.disconnect();
            if (closed || passGeneration !== sessionGeneration) {
              return;
            }
            await powersync.db.connect(powersync.connector);
          }
        } catch {
          // The snapshot still re-reads; the next signal retries the session.
        }
      }
      if (!closed && passGeneration === sessionGeneration) {
        refresh();
      }
    };

    const signal = (): void => {
      if (closed) {
        return;
      }
      if (!online) {
        held = true;
        return;
      }
      if (running) {
        again = true;
        return;
      }
      running = true;
      void pass().finally(() => {
        running = false;
        if (again && !closed) {
          again = false;
          signal();
        }
      });
    };

    const versionSql =
      versionRows === undefined ? undefined : authzVersionQuery(versionRows);
    const catchUp =
      source !== undefined ||
      versionSql !== undefined ||
      versionSource !== undefined;

    const syncedVersion = async (user: string): Promise<number | undefined> => {
      if (source !== undefined) {
        return source.authzVersion();
      }
      if (versionSql !== undefined && powersync !== undefined) {
        return highestVersion(await powersync.db.getAll(versionSql, [user]));
      }
      if (versionSource !== undefined) {
        return versionSource.current();
      }
      return undefined;
    };

    const checkVersion = async (): Promise<void> => {
      if (!catchUp) {
        return;
      }
      const checkGeneration = sessionGeneration;
      const current = await currentSession(supabase);
      if (current === null || closed || checkGeneration !== sessionGeneration) {
        return;
      }
      const token = tokenVersion(current.access_token);
      try {
        const synced = await syncedVersion(current.user.id);
        if (
          !closed &&
          checkGeneration === sessionGeneration &&
          token !== undefined &&
          synced !== undefined &&
          synced > token
        ) {
          signal();
        }
      } catch {
        // An unreadable table answers nothing; the topic still signals.
      }
    };

    const leave = (): void => {
      joins += 1;
      if (channel !== undefined) {
        supabase.removeChannel(channel);
        channel = undefined;
      }
      if (offVersionSource !== undefined) {
        offVersionSource();
        offVersionSource = undefined;
      }
    };

    const cancelSessionWork = (): void => {
      sessionGeneration += 1;
      again = false;
      held = false;
      leave();
      if (watching !== undefined) {
        watching.abort();
        watching = undefined;
      }
    };

    const join = async (): Promise<void> => {
      joins += 1;
      const generation = joins;
      const sessionGen = sessionGeneration;
      const current = await currentSession(supabase);
      if (
        closed ||
        generation !== joins ||
        sessionGen !== sessionGeneration ||
        current === null
      ) {
        return;
      }
      activeUserId = current.user.id;
      leave();
      if (versionSource === undefined) {
        channel = supabase.channel(authzUserTopic(current.user.id), {
          config: { private: true },
        });
        channel.on("broadcast", { event: AUTHZ_EVENT }, () => {
          signal();
        });
        channel.subscribe();
      } else {
        offVersionSource = versionSource.subscribe(() => {
          signal();
        });
      }
      if (
        versionSql !== undefined &&
        powersync !== undefined &&
        watching === undefined
      ) {
        watching = new AbortController();
        powersync.db.watch(
          versionSql,
          [current.user.id],
          {
            onResult: () => {
              void checkVersion();
            },
          },
          { signal: watching.signal },
        );
      }
    };

    const authSubscription = supabase.auth.onAuthStateChange?.(
      (event, session) => {
        if (closed) {
          return;
        }
        if (event === "SIGNED_OUT" || session === null) {
          activeUserId = undefined;
          cancelSessionWork();
          onSignOut?.();
          return;
        }
        if (activeUserId === undefined && event === "SIGNED_IN") {
          activeUserId = session.user.id;
          void join();
          signal();
          return;
        }
        if (activeUserId !== undefined && session.user.id !== activeUserId) {
          activeUserId = session.user.id;
          cancelSessionWork();
          onSignOut?.();
          void join();
          signal();
        }
      },
    );

    void join();
    const offForeground = appStateForeground(options.appState)((active) => {
      leave();
      if (active === false) {
        return;
      }
      void join();
      if (catchUp) {
        void checkVersion();
      } else {
        signal();
      }
    });
    const offOnline =
      options.netInfo === undefined
        ? undefined
        : netInfoOnline(options.netInfo)((next) => {
            online = next;
            if (next && held) {
              held = false;
              signal();
            }
          });
    return () => {
      closed = true;
      cancelSessionWork();
      authSubscription?.data.subscription.unsubscribe();
      offForeground();
      offOnline?.();
    };
  };
}
