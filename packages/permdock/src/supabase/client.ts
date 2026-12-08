import type { RefreshTrigger } from "../client/refresh-on.ts";

import { AUTHZ_EVENT, authzUserTopic } from "./authz-topic.ts";

// Structural because of supabase/supabase-js#2897: replace with the channel
// interface realtime-js exports once it ships.
/** The part of a supabase-js `RealtimeChannel` the trigger uses. */
export type RealtimeRefreshChannel = {
  readonly on: (
    type: "broadcast",
    filter: { readonly event: string },
    callback: (message: unknown) => void,
  ) => unknown;
  readonly subscribe: (
    callback?: (status: string, error?: Error) => void,
  ) => unknown;
};

// Structural because of supabase/supabase-js#2897 and
// supabase/supabase-js#2949. Replace with the published interfaces.
/** The part of a browser supabase-js client the trigger uses. */
export type RealtimeRefreshClient<
  C extends RealtimeRefreshChannel = RealtimeRefreshChannel,
> = {
  readonly channel: (
    topic: string,
    options: { readonly config: { readonly private: boolean } },
  ) => C;
  readonly removeChannel: (channel: C) => unknown;
  /**
   * The client's Realtime connection. When present, the trigger awaits
   * `setAuth()` before it joins, so the first join carries the user's token.
   */
  readonly realtime?: {
    readonly setAuth: (token?: string | null) => Promise<void>;
  };
};

export type SupabaseRealtimeRefreshOptions<
  C extends RealtimeRefreshChannel = RealtimeRefreshChannel,
> = {
  /** The signed-in user's id, the `sub` of their token. */
  readonly userId: string;
  /**
   * A channel on `authz:<userId>` the app already owns. The trigger binds the
   * `changed` event to it and never subscribes or removes it; without it, the
   * trigger is the only owner of the channel it opens and removes.
   */
  readonly channel?: C;
  /**
   * `subscribeForeground` from `permdock/react-native`, or any function of that
   * shape. The trigger's own channel is removed when `active` is `false` and
   * opened again on the return, followed by one `refresh()` for the bumps sent
   * while it was away; an app-owned channel only gets the `refresh()`.
   */
  readonly foreground?: (listener: (active?: boolean) => void) => () => void;
};

/**
 * A `refreshOn` trigger on the user's private `authz:<uid>` Realtime topic,
 * where the generated version trigger sends each bump, for apps without
 * better-supabase. The `realtime.messages` receive policy from
 * `supabase.hook.broadcast` lets each user join only their own topic. With
 * better-supabase, use `authzChangeRefresh` on `SessionProvider` instead.
 */
export function supabaseRealtimeRefresh<C extends RealtimeRefreshChannel>(
  client: RealtimeRefreshClient<C>,
  options: SupabaseRealtimeRefreshOptions<C>,
): RefreshTrigger {
  return (refresh) => {
    let stopped = false;
    const onChange = (): void => {
      if (!stopped) {
        refresh();
      }
    };
    const shared = options.channel;
    if (shared !== undefined) {
      shared.on("broadcast", { event: AUTHZ_EVENT }, onChange);
    }
    // A join with no token is refused on a private topic. realtime-js rejoins
    // an errored channel on its own timer, with the token setAuth stores.
    let rejoined = false;
    const onStatus = (status: string): void => {
      if (stopped) {
        return;
      }
      if (status === "CHANNEL_ERROR" || status === "TIMED_OUT") {
        rejoined = true;
        client.realtime?.setAuth().catch(() => undefined);
        return;
      }
      if (status === "SUBSCRIBED" && rejoined) {
        // Bumps sent while the channel was out were missed.
        rejoined = false;
        refresh();
      }
    };
    const open = (): C | undefined => {
      if (shared !== undefined) {
        return undefined;
      }
      const channel = client.channel(authzUserTopic(options.userId), {
        config: { private: true },
      });
      channel.on("broadcast", { event: AUTHZ_EVENT }, onChange);
      const auth = client.realtime?.setAuth();
      if (auth === undefined) {
        channel.subscribe(onStatus);
        return channel;
      }
      // A channel closed while the token loads is never joined.
      const join = (): void => {
        if (owned === channel) {
          channel.subscribe(onStatus);
        }
      };
      auth.then(join, join);
      return channel;
    };
    let owned = open();
    const close = (): void => {
      if (owned !== undefined) {
        client.removeChannel(owned);
        owned = undefined;
      }
    };
    const offForeground = options.foreground?.((active) => {
      if (stopped) {
        return;
      }
      if (active === false) {
        close();
        return;
      }
      owned ??= open();
      refresh();
    });
    return () => {
      stopped = true;
      offForeground?.();
      close();
    };
  };
}
