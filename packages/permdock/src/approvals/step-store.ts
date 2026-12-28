/** Who holds an approval, and whether that step spent it. */
export type StepClaim = {
  /** The step that claimed the approval first. */
  readonly step: string;
  /** `true` once the holder consumed the approval and `settle` recorded it. */
  readonly spent: boolean;
};

/**
 * Remembers which step spent an approval, so a replay of that step resumes
 * again and no other call does. `resumeDecision` claims the approval for its
 * `step` before it consumes it and settles the claim after. `approval` is the
 * request's `id`, so a later request for the same call starts unclaimed. Share
 * one store across instances when a step can replay on another one.
 */
export type StepStore = {
  /** Names the implementation in errors and events. */
  readonly name?: string;
  /**
   * Records `step` as the holder of `approval` when nothing holds it, and
   * answers the holder. Must be atomic: two calls for one approval never answer
   * different holders.
   */
  claim: (approval: string, step: string) => StepClaim | Promise<StepClaim>;
  /** Marks the claim on `approval` spent; does nothing without a claim. */
  settle: (approval: string) => void | Promise<void>;
};

export type MemoryStepStoreOptions = {
  /** Most claims kept; the oldest go first. Default 10,000. */
  readonly max?: number;
};

const DEFAULT_MAX = 10_000;

/**
 * A `StepStore` in this process. It holds for one server only: a step that
 * replays on another instance finds no claim there and is denied, so use a
 * shared store for durable runs.
 */
export function memoryStepStore(
  options: MemoryStepStoreOptions = {},
): StepStore {
  const max = options.max ?? DEFAULT_MAX;
  const claims = new Map<string, StepClaim>();
  return {
    name: "memory",
    claim(approval, step): StepClaim {
      const held = claims.get(approval);
      if (held !== undefined) {
        return held;
      }
      const claim = Object.freeze({ step, spent: false });
      claims.set(approval, claim);
      if (claims.size > max) {
        const oldest = claims.keys().next();
        if (oldest.done !== true) {
          claims.delete(oldest.value);
        }
      }
      return claim;
    },
    settle(approval): void {
      const held = claims.get(approval);
      if (held !== undefined) {
        claims.set(approval, Object.freeze({ step: held.step, spent: true }));
      }
    },
  };
}
