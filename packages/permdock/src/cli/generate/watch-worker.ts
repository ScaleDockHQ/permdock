import { resolve } from "node:path";
import { parentPort, workerData } from "node:worker_threads";

import { isRecord } from "../../core/compact.ts";
import { describeError } from "../core/errors.ts";
import { readConfig } from "../project/config.ts";
import { executeGenerate } from "./execute.ts";
import { DEFAULT_OWNERSHIP_MANIFEST_PATH } from "./ownership.ts";

export type WatchReply =
  | {
      readonly ok: true;
      readonly summary: {
        readonly created: number;
        readonly updated: number;
        readonly unchanged: number;
        readonly planned: number;
        readonly skipped: number;
      };
      readonly written: readonly string[];
      readonly inputs: readonly string[];
    }
  | { readonly ok: false; readonly message: string };

type WatchRequest = {
  readonly cwd: string;
  readonly configFile?: string;
  readonly policy?: string;
  readonly only: readonly string[];
  readonly noCache: boolean;
  readonly cacheDir?: string;
  readonly concurrency?: number;
};

function stringList(value: unknown): readonly string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const items: string[] = [];
  for (const item of value) {
    if (typeof item !== "string") {
      return undefined;
    }
    items.push(item);
  }
  return items;
}

function requestOf(value: unknown): WatchRequest {
  if (!isRecord(value) || typeof value["cwd"] !== "string") {
    throw new Error("generate worker received no request");
  }
  const only = stringList(value["only"]);
  if (only === undefined) {
    throw new Error("generate worker received no request");
  }
  const concurrency = value["concurrency"];
  return {
    cwd: value["cwd"],
    ...(typeof value["configFile"] === "string"
      ? { configFile: value["configFile"] }
      : {}),
    ...(typeof value["policy"] === "string" ? { policy: value["policy"] } : {}),
    only,
    noCache: value["noCache"] === true,
    ...(typeof value["cacheDir"] === "string"
      ? { cacheDir: value["cacheDir"] }
      : {}),
    ...(typeof concurrency === "number" ? { concurrency } : {}),
  };
}

/**
 * One generate for a watch tick. A missing or invalid request is a reply, not a
 * throw: the parent thread prints the message and keeps watching.
 */
export async function watchReply(value: unknown): Promise<WatchReply> {
  try {
    const request = requestOf(value);
    // Each cycle runs in a new worker with an empty module cache, so Node's own
    // import already reads the edited files; jiti stays the fallback it is in
    // a plain `generate`, and a project without it can still watch.
    const loaded = await readConfig(request.cwd, request.configFile);
    const executed = await executeGenerate({
      cwd: request.cwd,
      config: loaded.config,
      policyPath:
        request.policy !== undefined && request.policy !== ""
          ? request.policy
          : loaded.config.policy,
      only: request.only,
      check: false,
      dryRun: false,
      noCache: request.noCache,
      ...(request.cacheDir === undefined ? {} : { cacheDir: request.cacheDir }),
      ...(request.concurrency === undefined
        ? {}
        : { concurrency: request.concurrency }),
    });
    const configPath =
      loaded.file === undefined ? [] : [resolve(request.cwd, loaded.file)];
    return {
      ok: true,
      summary: executed.summary,
      written: [
        ...executed.written,
        resolve(request.cwd, DEFAULT_OWNERSHIP_MANIFEST_PATH),
      ],
      inputs: [...executed.inputs, ...configPath],
    };
  } catch (error) {
    return { ok: false, message: describeError(error) };
  }
}

if (parentPort !== null) {
  const reply = await watchReply(workerData);
  // oxlint-disable-next-line unicorn/require-post-message-target-origin -- a worker port has no origin; the transfer list is the second argument
  parentPort.postMessage(reply);
}
