import type { RealtimeChannel } from "@supabase/supabase-js";

import { expect, test } from "@playwright/test";

import type { Person } from "./people.ts";

import { worldDown } from "../../src/topics.ts";
import { person, realtimeReady, seat, world } from "./people.ts";

const MAP = "harbour";

type Joined = {
  readonly channel: RealtimeChannel;
  readonly status: string;
  readonly ticks: readonly unknown[];
};

/** Joins the topic with the person's own token and collects what arrives. */
async function join(who: Person, worldId: string): Promise<Joined> {
  await who.client.realtime.setAuth();
  const channel = who.client.channel(worldDown.topic({ worldId, map: MAP }), {
    config: { private: true, broadcast: { ack: true } },
  });
  const ticks: unknown[] = [];
  channel.on("broadcast", { event: "state" }, ({ payload }) => {
    ticks.push(payload);
  });
  const { promise, resolve } = Promise.withResolvers<string>();
  channel.subscribe((status) => {
    resolve(status);
  });
  return { channel, status: await promise, ticks };
}

async function takeSeat(who: Person, worldId: string): Promise<void> {
  const { error } = await who.client.rpc("take_seat", {
    p_world: worldId,
    p_map: MAP,
  });
  expect(error).toBeNull();
}

async function send(to: Joined, tick: number): Promise<string> {
  const answer = await to.channel.send({
    type: "broadcast",
    event: "state",
    payload: { tick },
  });
  return answer;
}

test("Realtime drops a removed member when the token refreshes, not before", async () => {
  await realtimeReady();
  const owner = await person("owner");
  const player = await person("player");
  const id = await world(owner, "Topic");
  await seat(id, player, "player");
  await takeSeat(owner, id);

  // The role allows it and the seat is missing.
  const early = await join(player, id);
  expect(early.status).toBe("CHANNEL_ERROR");
  await player.client.removeAllChannels();

  await takeSeat(player, id);
  const host = await join(owner, id);
  const guest = await join(player, id);
  expect([host.status, guest.status]).toEqual(["SUBSCRIBED", "SUBSCRIBED"]);
  expect(await send(host, 1)).toBe("ok");
  await expect.poll(() => guest.ticks).toEqual([{ tick: 1 }]);
  // `world.update` sends; a player holds `world.play` only.
  expect(await send(guest, 99)).toBe("error");

  const kicked = await owner.client
    .from("world_members")
    .delete()
    .eq("world_id", id)
    .eq("user_id", player.id)
    .select("user_id");
  expect(kicked.data).toHaveLength(1);
  // Realtime caches the answer it gave at the join.
  expect(await send(host, 2)).toBe("ok");
  await expect.poll(() => guest.ticks).toEqual([{ tick: 1 }, { tick: 2 }]);

  const refreshed = await player.client.auth.refreshSession();
  await player.client.realtime.setAuth(refreshed.data.session?.access_token);
  await expect.poll(() => guest.channel.state).toBe("closed");
  expect(await send(host, 3)).toBe("ok");
  const again = await join(player, id);
  expect(again.status).toBe("CHANNEL_ERROR");
  expect(guest.ticks).toEqual([{ tick: 1 }, { tick: 2 }]);

  await Promise.all([
    owner.client.removeAllChannels(),
    player.client.removeAllChannels(),
  ]);
});
