import { PostgreSqlContainer } from "@testcontainers/postgresql";
import { execFileSync } from "node:child_process";
import {
  chownSync,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout } from "node:timers/promises";
import { getContainerRuntimeClient } from "testcontainers";
import { inject } from "vitest";

/** The majors of the two images: `startPostgres` runs 16, `startPostgres17` 17. */
type Major = 16 | 17;

/** Where package managers put the `bin` folder of a Postgres major. */
function nativeBins(major: Major): readonly string[] {
  return [
    `/usr/lib/postgresql/${String(major)}/bin`,
    `/usr/pgsql-${String(major)}/bin`,
    `/opt/homebrew/opt/postgresql@${String(major)}/bin`,
    `/usr/local/opt/postgresql@${String(major)}/bin`,
  ];
}

/**
 * A native Postgres, the `initdb` data folder each of its clusters copies, and
 * the run's folder that holds every cluster, so teardown can stop them all.
 */
export type NativeServer = {
  readonly bin: string;
  readonly template: string;
  readonly run: string;
};

/** How this run starts Postgres; the global setup decides once and provides it. */
export type Database = {
  /** A container runtime testcontainers can reach. */
  readonly containers: boolean;
  /** Native servers in place of the 16 and 17 images, or null to use containers. */
  readonly native: {
    readonly 16: NativeServer;
    readonly 17: NativeServer;
  } | null;
};

declare module "vitest" {
  export interface ProvidedContext {
    readonly database: Database;
  }
}

export type Postgres17 = {
  /** A superuser connection string to the `postgres` database. */
  readonly url: string;
  readonly stop: () => Promise<void>;
};

type Owner = { readonly uid: number; readonly gid: number };

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      server.close(() => {
        if (address === null || typeof address === "string") {
          reject(new Error("PermDock test: no port for Postgres"));
          return;
        }
        resolve(address.port);
      });
    });
  });
}

function idOf(user: string): Owner | null {
  try {
    const id = (flag: string): number =>
      Number(execFileSync("id", [flag, user], { encoding: "utf8" }).trim());
    return { uid: id("-u"), gid: id("-g") };
  } catch {
    return null;
  }
}

/**
 * `initdb` and `postgres` refuse to run as root, and cloud sessions run as
 * root, so a root process runs them as `postgres` or `nobody`. Null when the
 * process is not root.
 */
function clusterOwner(): Owner | null {
  if (process.getuid?.() !== 0) {
    return null;
  }
  const owner = idOf("postgres") ?? idOf("nobody");
  if (owner === null) {
    throw new Error(
      "PermDock test: running as root with neither a postgres nor a nobody user to own the cluster",
    );
  }
  return owner;
}

/** Runs a Postgres program from `bin` as `owner` when there is one. */
function pg(
  bin: string,
  program: string,
  args: readonly string[],
  owner: Owner | null,
): string {
  return execFileSync(join(bin, program), args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    ...(owner === null ? {} : { uid: owner.uid, gid: owner.gid }),
  });
}

/** A new folder in `parent` that `owner` can write. */
function ownedDir(prefix: string, owner: Owner | null, parent: string): string {
  const dir = mkdtempSync(join(parent, prefix));
  if (owner !== null) {
    chownSync(dir, owner.uid, owner.gid);
  }
  return dir;
}

function initdb(bin: string, data: string, owner: Owner | null): void {
  pg(
    bin,
    "initdb",
    ["-D", data, "-U", "postgres", "--auth=trust", "-E", "UTF8", "--no-sync"],
    owner,
  );
}

/** The major version of the `postgres` in `bin`, or a reason it has none. */
function nativeMajor(bin: string): number | string {
  if (!existsSync(join(bin, "initdb")) || !existsSync(join(bin, "postgres"))) {
    return `${bin} has no initdb and postgres`;
  }
  const version = pg(bin, "postgres", ["--version"], null);
  const major = /\(PostgreSQL\) (\d+)/u.exec(version)?.[1];
  return major === undefined ? `${bin}: ${version.trim()}` : Number(major);
}

async function hasContainerRuntime(): Promise<boolean> {
  try {
    await getContainerRuntimeClient();
    return true;
  } catch {
    return false;
  }
}

const NO_DATABASE = `PermDock integration tests need Postgres 17 and found no way to start it. Provide one of:
- A container runtime that testcontainers finds, such as a running Docker daemon. CI uses this.
- A native Postgres 17, found in ${nativeBins(17).join(", ")}, or named by PERMDOCK_POSTGRES_BIN (its bin folder). A native Postgres 16 next to it stands in for the postgres:16 image that most suites use, so plan snapshots match CI. On Debian or Ubuntu, as root:
    apt-get install -y postgresql-common && /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y && apt-get install -y postgresql-16 postgresql-17
  On macOS: brew install postgresql@16 postgresql@17`;

function findNative(major: Major): string | null {
  return (
    nativeBins(major).find((candidate) => nativeMajor(candidate) === major) ??
    null
  );
}

/**
 * Decides once per run how suites start Postgres. `PERMDOCK_POSTGRES_BIN` wins;
 * otherwise a container runtime, as on CI; otherwise a native Postgres 17 found
 * on the machine, with a native 16 for the 16 image when there is one. Throws
 * one message naming both ways when there is neither. Each native server gets a
 * template cluster that every suite copies.
 */
export async function probeDatabase(): Promise<Database> {
  const containers = await hasContainerRuntime();
  const override = process.env["PERMDOCK_POSTGRES_BIN"];
  let bin: string | null = null;
  if (override !== undefined && override !== "") {
    const major = nativeMajor(override);
    if (major !== 17) {
      throw new Error(
        `PERMDOCK_POSTGRES_BIN must name the bin folder of Postgres 17; ${typeof major === "number" ? `${override} holds Postgres ${String(major)}` : major}.`,
      );
    }
    bin = override;
  } else if (!containers) {
    bin = findNative(17);
    if (bin === null) {
      throw new Error(NO_DATABASE);
    }
  }
  if (bin === null) {
    return { containers, native: null };
  }
  const owner = clusterOwner();
  const run = ownedDir("permdock-pg-", owner, tmpdir());
  const server = (serverBin: string): NativeServer => {
    const template = join(ownedDir("template-", owner, run), "data");
    initdb(serverBin, template, owner);
    return { bin: serverBin, template, run };
  };
  const native17 = server(bin);
  const bin16 = findNative(16);
  return {
    containers,
    native: { 16: bin16 === null ? native17 : server(bin16), 17: native17 },
  };
}

/** A fresh cluster of `server`, copied from its template. */
export async function startNative({
  bin,
  template,
  run,
}: NativeServer): Promise<Postgres17> {
  const owner = clusterOwner();
  const dir = ownedDir("cluster-", owner, run);
  const data = join(dir, "data");
  // `cp -a` keeps the owner and the 0700 mode Postgres checks.
  execFileSync("cp", ["-a", template, data]);
  const port = await freePort();
  // Throwaway data, as in the container: nothing waits on a flush.
  pg(
    bin,
    "pg_ctl",
    [
      "-D",
      data,
      "-o",
      `-p ${String(port)} -k ${dir} -c listen_addresses=127.0.0.1 -c fsync=off -c synchronous_commit=off -c full_page_writes=off`,
      "-l",
      join(dir, "log"),
      "-w",
      "start",
    ],
    owner,
  );
  return {
    url: `postgresql://postgres@127.0.0.1:${String(port)}/postgres`,
    stop: () => {
      pg(bin, "pg_ctl", ["-D", data, "-m", "fast", "stop"], owner);
      rmSync(dir, { recursive: true, force: true });
      return Promise.resolve();
    },
  };
}

/**
 * Stops every cluster still running in `run` and removes it. A suite whose
 * setup throws never calls `stop`, and pg_ctl detaches the server from the
 * worker, so the global teardown ends what the suites left.
 */
export async function stopRun(run: string): Promise<void> {
  const pids: number[] = [];
  for (const entry of readdirSync(run)) {
    const pidFile = join(run, entry, "data", "postmaster.pid");
    if (existsSync(pidFile)) {
      const pid = Number(readFileSync(pidFile, "utf8").split("\n")[0]);
      try {
        // SIGINT is the fast shutdown `pg_ctl -m fast` sends.
        process.kill(pid, "SIGINT");
        pids.push(pid);
      } catch {
        // The server already exited.
      }
    }
  }
  const alive = (pid: number): boolean => {
    try {
      process.kill(pid, 0);
      return true;
    } catch {
      return false;
    }
  };
  for (let wait = 0; wait < 100 && pids.some(alive); wait += 1) {
    await setTimeout(100);
  }
  rmSync(run, { recursive: true, force: true });
}

/**
 * True where a suite that needs an image of its own (`supabase/postgres`,
 * OpenFGA, SpiceDB) must skip: no container runtime, outside CI. On CI a
 * missing runtime still fails the suite.
 */
export function withoutContainers(): boolean {
  const ci = process.env["CI"];
  return !inject("database").containers && (ci === undefined || ci === "");
}

/**
 * One throwaway Postgres 17 cluster per suite, with no Supabase roles or
 * schemas: the suite installs its own stub. The superuser is `postgres`, as on
 * Supabase, where it owns the migrated functions. The cluster is new either
 * way, because roles are cluster-wide; `probeDatabase` picks native or
 * container.
 */
export async function startPostgres17(): Promise<Postgres17> {
  const native = inject("database").native;
  if (native !== null) {
    return startNative(native[17]);
  }
  const container = await new PostgreSqlContainer("postgres:17-alpine")
    .withUsername("postgres")
    .start();
  return {
    url: container.getConnectionUri(),
    stop: async () => {
      await container.stop();
    },
  };
}
