import { resolve } from "node:path";

import type { Policy } from "../../index.ts";
import type { SupabaseManifestTableRead } from "../../supabase/manifest.ts";
import type { CollectOutcome } from "../collect.ts";
import type { SqlConnect } from "../pg.ts";
import type {
  DoctorFiles,
  DoctorInput,
  DoctorSource,
} from "../shared/doctor-types.ts";
import type { CliIo, PermDockConfig } from "../types.ts";

import { runCollect } from "../collect.ts";
import { describeError } from "../core/errors.ts";
import { doctorSrcPath, listSourceFiles, rel } from "../files.ts";
import { tryKeyReasons } from "../rls/key-reasons.ts";
import { committedManifest, manifestTableReads } from "../rls/table-reads.ts";
import { nodeFiles } from "../shared/doctor-files.ts";
import { schemaTables } from "../sql/schema-tables.ts";
import { asPolicy, loadModule, pickNamed } from "./load.ts";

export type PolicyLoad =
  | { readonly status: "unset" }
  | { readonly status: "loaded"; readonly policy: Policy }
  | {
      readonly status: "failed";
      readonly path: string;
      readonly message: string;
    };

/**
 * One command's view of the project: the config, the source files, the policy
 * module and the `collect --check` scan. Each load runs at most once, on first
 * use, so a `doctor --only` run reads only what its checks need.
 */
export type Project = Required<DoctorInput> & {
  readonly now: Date;
  readonly io: CliIo;
  /** The database `doctor --db-url-stdin` checks against; absent without one. */
  readonly database?: { readonly url: string; readonly connect: SqlConnect };
  /** The files under `doctor.srcPath`, else `collect.srcPath`, read once. */
  readonly sources: () => readonly DoctorSource[];
  readonly policyLoad: () => Promise<PolicyLoad>;
};

export function loadProject(input: {
  readonly cwd: string;
  readonly config: PermDockConfig;
  readonly now: Date;
  readonly io: CliIo;
  readonly files?: DoctorFiles;
  readonly database?: Project["database"];
}): Project {
  const { cwd, config } = input;
  const files = readOnce(input.files ?? nodeFiles);
  let sources: readonly DoctorSource[] | undefined;
  let policyLoad: Promise<PolicyLoad> | undefined;
  let collected: Promise<CollectOutcome> | undefined;
  let tables: ReturnType<typeof schemaTables> | undefined;
  let tableReads: Promise<readonly SupabaseManifestTableRead[]> | undefined;

  const loadPolicy = (): Promise<PolicyLoad> => {
    policyLoad ??= readPolicy(cwd, config.policy);
    return policyLoad;
  };
  const policy = async (): Promise<Policy | undefined> => {
    const load = await loadPolicy();
    return load.status === "loaded" ? load.policy : undefined;
  };

  return {
    cwd,
    config,
    files,
    now: input.now,
    io: input.io,
    ...(input.database === undefined ? {} : { database: input.database }),
    sources: () => {
      sources ??= listSourceFiles(cwd, doctorSrcPath(config)).map((file) => ({
        file: rel(cwd, file),
        text: files.read(file),
      }));
      return sources;
    },
    policyLoad: loadPolicy,
    policy,
    collected: () => {
      collected ??= runCollect({
        cwd,
        config,
        collect: config.collect ?? {},
        scanPath: doctorSrcPath(config),
        check: true,
        now: input.now,
        io: input.io,
        loadPolicy: policy,
      });
      return collected;
    },
    schemaTables: () => {
      tables ??= schemaTables(cwd);
      return tables;
    },
    manifestTableReads: () => {
      if (tableReads === undefined) {
        const manifest = committedManifest(cwd);
        tableReads =
          manifest === undefined
            ? Promise.resolve([])
            : policy().then((loaded) =>
                manifestTableReads(
                  cwd,
                  config,
                  manifest,
                  loaded === undefined
                    ? undefined
                    : tryKeyReasons(config, loaded, cwd),
                ),
              );
      }
      return tableReads;
    },
  };
}

/**
 * `files` with each path read once for this project: a doctor run used to read
 * every migration once per SQL check.
 */
function readOnce(files: DoctorFiles): DoctorFiles {
  const texts = new Map<string, string>();
  return {
    ...files,
    read: (path) => {
      let text = texts.get(path);
      if (text === undefined) {
        text = files.read(path);
        texts.set(path, text);
      }
      return text;
    },
  };
}

async function readPolicy(
  cwd: string,
  path: string | undefined,
): Promise<PolicyLoad> {
  if (path === undefined) {
    return { status: "unset" };
  }
  try {
    const policy = asPolicy(
      pickNamed(await loadModule(resolve(cwd, path)), ["policy"]),
    );
    return { status: "loaded", policy };
  } catch (error) {
    return { status: "failed", path, message: describeError(error) };
  }
}
