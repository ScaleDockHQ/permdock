/**
 * Timing assertions of the `rls-bench` project. Every ceiling and ratio in
 * `bench/` was measured on Apple silicon macOS, the platform of
 * `scripts/runtime-perf.json` and `scripts/hook-bench.json`. A shared Linux
 * runner has other cores and other neighbours, so there a timing assertion only
 * reports. Plan shapes, row counts and function calls stay asserted
 * everywhere.
 */
const BASELINE_PLATFORM = "darwin-arm64";

const PLATFORM = `${process.platform}-${process.arch}`;

/** Whether this machine is the one the recorded timings come from. */
export const TIMINGS_ENFORCED = PLATFORM === BASELINE_PLATFORM;

/**
 * Runs `assertion` and lets its failure fail the test on the baseline platform.
 * Elsewhere a failure prints as a note and the test goes on.
 */
export function timing(label: string, assertion: () => void): void {
  if (TIMINGS_ENFORCED) {
    assertion();
    return;
  }
  try {
    assertion();
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    process.stdout.write(
      `note: ${label} is over its timing; timings are enforced only on ${BASELINE_PLATFORM}, this is ${PLATFORM}: ${reason}\n`,
    );
  }
}
