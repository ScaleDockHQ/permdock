import type { IAsyncProperty, IProperty, Parameters } from "fast-check";

import { assert } from "fast-check";
import path from "node:path";
import { env } from "node:process";
import { expect } from "vitest";

/**
 * The seed every property test runs with, so the unit suite is deterministic.
 * Change it only on purpose: a new seed explores new cases and can turn up a
 * failure unrelated to the change that moved it.
 */
const DEFAULT_SEED = 20_261_215;

const PACKAGE_ROOT = path.resolve(import.meta.dirname, "../..");

function envNumber(name: string): number | undefined {
  const raw = env[name];
  if (raw === undefined || raw === "") {
    return undefined;
  }
  const value = Number(raw);
  if (!Number.isInteger(value)) {
    throw new TypeError(`${name} must be an integer, got '${raw}'`);
  }
  return value;
}

function runFactor(): number {
  return Math.max(1, envNumber("PERMDOCK_PROPERTY_RUNS") ?? 1);
}

/**
 * The run parameters of a property test: the fixed seed, or
 * `PERMDOCK_PROPERTY_SEED` and `PERMDOCK_PROPERTY_PATH` to replay a failure,
 * and `numRuns` times `PERMDOCK_PROPERTY_RUNS` (default 1) for a wider search.
 */
export function propertyParameters<T>(
  numRuns: number,
  extra: Parameters<T> = {},
): Parameters<T> {
  const seed = envNumber("PERMDOCK_PROPERTY_SEED") ?? DEFAULT_SEED;
  const replayPath = env["PERMDOCK_PROPERTY_PATH"];
  return {
    ...extra,
    seed,
    numRuns: numRuns * runFactor(),
    ...(replayPath === undefined || replayPath === ""
      ? {}
      : { path: replayPath }),
  };
}

/**
 * A Vitest timeout for a property test whose `numRuns` take about `perRun`
 * milliseconds each, widened with `PERMDOCK_PROPERTY_RUNS`.
 */
export function propertyTimeout(numRuns: number, perRun = 100): number {
  return Math.max(15_000, numRuns * runFactor() * perRun);
}

/**
 * The command that replays a failure. fast-check's own report above it names
 * the seed, the path and the shrunk counterexample.
 */
function replayHint(
  seed: number | undefined,
  replayPath: string | undefined,
): string {
  const variables = [
    `PERMDOCK_PROPERTY_SEED=${String(seed)}`,
    ...(replayPath === undefined
      ? []
      : [`PERMDOCK_PROPERTY_PATH='${replayPath}'`]),
  ].join(" ");
  const file = expect.getState().testPath;
  const target =
    file === undefined ? "<test file>" : path.relative(PACKAGE_ROOT, file);
  return `Replay: ${variables} pnpm --filter permdock exec vitest run ${target}`;
}

function failedPath(error: unknown): string | undefined {
  const message = error instanceof Error ? error.message : String(error);
  return /path: "([^"]*)"/u.exec(message)?.[1];
}

function withHint(error: unknown, seed: number | undefined): Error {
  const hint = replayHint(seed, failedPath(error));
  if (error instanceof Error) {
    error.message = `${error.message}\n\n${hint}`;
    return error;
  }
  return new Error(`${String(error)}\n\n${hint}`);
}

/** `fc.assert` with `propertyParameters`; a failure adds the replay command. */
export function assertProperty<Ts>(
  property: IProperty<Ts>,
  numRuns: number,
  extra: Parameters<Ts> = {},
): void {
  const parameters = propertyParameters(numRuns, extra);
  try {
    assert(property, parameters);
  } catch (error) {
    throw withHint(error, parameters.seed);
  }
}

/** The async form of `assertProperty`. */
export async function assertAsyncProperty<Ts>(
  property: IAsyncProperty<Ts>,
  numRuns: number,
  extra: Parameters<Ts> = {},
): Promise<void> {
  const parameters = propertyParameters(numRuns, extra);
  try {
    await assert(property, parameters);
  } catch (error) {
    throw withHint(error, parameters.seed);
  }
}
