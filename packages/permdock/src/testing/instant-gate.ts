export type InstantGateInput<TPage> = {
  readonly page: TPage;
  /**
   * `instant` from `@next/playwright`: runs the callback while Next.js holds
   * back every dynamic response, so the page shows only what a prefetch
   * carried.
   */
  readonly instant: (page: TPage, run: () => Promise<void>) => Promise<void>;
  /** Starts the navigation, such as a click on a link. */
  readonly navigate: () => Promise<void>;
  /** Whether the gated content is on screen now. */
  readonly shows: () => Promise<boolean>;
  /**
   * Waits until the navigation settled after `instant` released it, such as for
   * the page title or a `data-ready` marker. Default: nothing.
   */
  readonly settle?: () => Promise<void>;
};

export type InstantGateResult = {
  /** The gated content showed in the shell the prefetch carried. */
  readonly shell: boolean;
  /** The gated content showed once the request answered. */
  readonly settled: boolean;
};

/**
 * Navigates under `instant()` and reads a permission gate twice: in the
 * prefetched shell and once the request answered. Throws when the shell showed
 * the content and the request then hid it, which means a prefetch or a cached
 * shell carried a grant the caller no longer holds. Assert on the result for
 * the rest, such as `{ shell: false, settled: true }` for a gate that waits for
 * `stage: 'navigation'`.
 */
export async function checkInstantGate<TPage>(
  input: InstantGateInput<TPage>,
): Promise<InstantGateResult> {
  let shell = false;
  await input.instant(input.page, async () => {
    await input.navigate();
    shell = await input.shows();
  });
  await input.settle?.();
  const settled = await input.shows();
  if (shell && !settled) {
    throw new Error(
      "PermDock: the prefetched shell showed gated content that the request then hid. A prefetch or a cached shell carried a grant the caller no longer holds: tag the snapshot loader with snapshotTag(), refresh after a role change with useAuthzSync(), or move the gate to stage: 'navigation'.",
    );
  }
  return { shell, settled };
}
