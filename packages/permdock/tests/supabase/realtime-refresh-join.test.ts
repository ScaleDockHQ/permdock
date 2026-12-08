import { RealtimeClient } from "@supabase/supabase-js";
import { afterEach, describe, expect, it, vi } from "vitest";

import { supabaseRealtimeRefresh } from "../../src/supabase/client.ts";

type Join = { readonly topic: string; readonly token: boolean };

const joins: Join[] = [];

/**
 * Stands in for the WebSocket realtime-js opens. It answers a join the way
 * Realtime answers a private channel: with an error when the join carries no
 * access token, and ok when it does. Every join frame is recorded.
 */
class FakeSocket {
  public static readonly CONNECTING = 0;
  public static readonly OPEN = 1;
  public static readonly CLOSING = 2;
  public static readonly CLOSED = 3;
  public readyState = 0;
  public binaryType = "arraybuffer";
  public bufferedAmount = 0;
  public onopen: ((event: object) => void) | undefined;
  public onmessage: ((event: { data: string }) => void) | undefined;
  public onclose: ((event: object) => void) | undefined;

  public constructor() {
    setTimeout(() => {
      this.readyState = 1;
      this.onopen?.({});
    }, 0);
  }

  public send(data: unknown): void {
    if (typeof data !== "string") {
      return;
    }
    // SAFETY: realtime-js sends Phoenix frames as a JSON array.
    const [joinRef, ref, topic, event, payload] = JSON.parse(data) as [
      unknown,
      unknown,
      string,
      string,
      { readonly access_token?: string },
    ];
    if (event !== "phx_join" && event !== "phx_leave") {
      return;
    }
    const token = event === "phx_join" && payload.access_token !== undefined;
    if (event === "phx_join") {
      joins.push({ topic, token });
    }
    const reply =
      event === "phx_join" && !token
        ? { status: "error", response: { reason: "Unauthorized" } }
        : { status: "ok", response: {} };
    queueMicrotask(() => {
      this.onmessage?.({
        data: JSON.stringify([joinRef, ref, topic, "phx_reply", reply]),
      });
    });
  }

  public close(): void {
    this.readyState = 3;
    setTimeout(() => {
      this.onclose?.({ code: 1000, wasClean: true });
    }, 0);
  }
}

const sockets: RealtimeClient[] = [];

/**
 * A Realtime client as supabase-js builds one: the access token comes from a
 * callback that reads the session, which resolves after the socket opens.
 */
function realtimeClient(
  tokens: readonly (string | null)[] = ["user-token"],
): RealtimeClient {
  let call = 0;
  const realtime = new RealtimeClient("wss://x.supabase.co/realtime/v1", {
    params: { apikey: "k" },
    // SAFETY: FakeSocket implements the WebSocket members realtime-js uses.
    transport: FakeSocket as unknown as typeof WebSocket,
    heartbeatIntervalMs: 3_600_000,
    accessToken: async () => {
      await new Promise((resolve) => {
        setTimeout(resolve, 20);
      });
      const token = tokens[Math.min(call, tokens.length - 1)] ?? null;
      call += 1;
      return token;
    },
  });
  sockets.push(realtime);
  return realtime;
}

const settled = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

function clientOf(realtime: RealtimeClient) {
  return {
    channel: (
      topic: string,
      options: { readonly config: { readonly private: boolean } },
    ) => realtime.channel(topic, options),
    removeChannel: (channel: ReturnType<typeof realtime.channel>) =>
      realtime.removeChannel(channel),
    realtime,
  };
}

describe("supabaseRealtimeRefresh joins", () => {
  afterEach(async () => {
    await Promise.all(sockets.map((socket) => socket.removeAllChannels()));
    await Promise.all(sockets.map((socket) => socket.disconnect()));
    sockets.length = 0;
    joins.length = 0;
  });

  it("joins the private topic once, with the user's token", async () => {
    const client = clientOf(realtimeClient());
    const refresh = vi.fn<() => void>();
    const off = supabaseRealtimeRefresh(client, { userId: "u1" })(refresh);
    await settled(200);
    expect(joins).toStrictEqual([{ topic: "realtime:authz:u1", token: true }]);
    expect(refresh).not.toHaveBeenCalled();
    off();
  });

  it("rejoins with the token after a refused join and refreshes once", async () => {
    // The session is not there for the first read, then it is.
    const client = clientOf(realtimeClient([null, "user-token"]));
    const refresh = vi.fn<() => void>();
    const off = supabaseRealtimeRefresh(client, { userId: "u1" })(refresh);
    await settled(1500);
    expect(joins).toStrictEqual([
      { topic: "realtime:authz:u1", token: false },
      { topic: "realtime:authz:u1", token: true },
    ]);
    expect(refresh).toHaveBeenCalledOnce();
    off();
  });

  it("never joins a channel closed while the token loads", async () => {
    const client = clientOf(realtimeClient());
    const off = supabaseRealtimeRefresh(client, { userId: "u1" })(
      () => undefined,
    );
    off();
    await settled(100);
    expect(joins).toStrictEqual([]);
  });
});
