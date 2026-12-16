/** Aborts after `ms`, or earlier when `signal` aborts. */
export function timeoutSignal(
  ms: number,
  signal?: AbortSignal | null,
): AbortSignal {
  const deadline = AbortSignal.timeout(ms);
  return signal === undefined || signal === null
    ? deadline
    : AbortSignal.any([signal, deadline]);
}

/** What `settleWithin` answers: the work's value, or that the time ran out. */
export type Settled<T> =
  | { readonly done: true; readonly value: T }
  | { readonly done: false };

/**
 * Settles as `work` does, or with `{ done: false }` after `ms` milliseconds.
 * The timer is cleared when `work` settles first, and a rejection after the
 * time ran out is handled by the race, so nothing is left behind. Each call
 * owns its timer.
 */
export async function settleWithin<T>(
  work: PromiseLike<T>,
  ms: number,
): Promise<Settled<T>> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<Settled<T>>((resolve) => {
    timer = setTimeout(() => {
      resolve({ done: false });
    }, ms);
  });
  try {
    return await Promise.race([
      Promise.resolve(work).then((value): Settled<T> => ({
        done: true,
        value,
      })),
      expired,
    ]);
  } finally {
    clearTimeout(timer);
  }
}
