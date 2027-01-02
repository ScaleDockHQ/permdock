import { defineTopic } from "better-supabase/realtime";
import { z } from "zod";

/** One map of a world: whoever runs it sends the state down to the players. */
export const WORLD_DOWN = "world:{worldId}:{map}:down";

export const worldDownOptions = {
  name: "world_down",
  events: { state: z.object({ tick: z.number().int() }) },
  send: true,
} as const;

/**
 * What the browser subscribes with. `scripts/topics.ts` adds `access`, which
 * needs the policy and so stays out of the bundle.
 */
export const worldDown = defineTopic(WORLD_DOWN, worldDownOptions);
