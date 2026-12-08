import type { Agent } from "package-manager-detector";

import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import type { Preset, PresetInput } from "../preset/index.ts";
import type { CommandResult, NextStep } from "./core/result.ts";

import {
  decodePreset,
  encodePreset,
  generatePreset,
  presetFlags,
  resolvePreset,
} from "../preset/index.ts";
import { CliError } from "./core/errors.ts";
import { applyFiles } from "./core/files.ts";
import { nonEmptyOr } from "./core/output.ts";
import { addLine } from "./core/peer.ts";
import { cliVersion } from "./core/version.ts";

/** The page a preset code opens in the builder. */
const CREATE_URL = "https://permdock.com/create";

export type InitOptions = {
  readonly cwd: string;
  /** A preset code from /create, or a selection from flags. */
  readonly preset: string | PresetInput;
  readonly src?: string;
  readonly dryRun?: boolean;
  /** Overwrite files that already exist; off by default. */
  readonly force?: boolean;
  /** The package manager the install line names; npm when unset. */
  readonly agent?: Agent;
};

/** What `permdock init --json` reports as `data`. */
export type InitReport = {
  readonly preset: string;
  readonly written: readonly string[];
  readonly kept: readonly string[];
  readonly dryRun: boolean;
  readonly install: string;
  /** The development dependencies the CLI needs to load the files. */
  readonly installDev: string;
  readonly shadcn: string | null;
  readonly docs: readonly string[];
};

function decoded(code: string, command: string): Preset {
  const preset = decodePreset(code);
  if (preset === undefined) {
    throw new CliError(
      "usage",
      `${command}: '${code}' is not a preset code this version reads; build one at ${CREATE_URL}`,
      { code: "invalid_value" },
    );
  }
  return preset;
}

/**
 * The version of the supabase-js the project at `cwd` resolves, walking up
 * `node_modules` folders as Node does. `NODE_PATH`, which package managers set
 * for the CLI's own process, is not searched.
 */
function installedSupabaseJs(cwd: string): string | undefined {
  for (let dir = resolve(cwd); ; dir = dirname(dir)) {
    const file = join(
      dir,
      "node_modules",
      "@supabase",
      "supabase-js",
      "package.json",
    );
    if (existsSync(file)) {
      try {
        const manifest: unknown = JSON.parse(readFileSync(file, "utf8"));
        const version: unknown =
          typeof manifest === "object" && manifest !== null
            ? Reflect.get(manifest, "version")
            : undefined;
        return typeof version === "string" ? version : undefined;
      } catch {
        return undefined;
      }
    }
    if (dirname(dir) === dir) {
      return undefined;
    }
  }
}

/** The first supabase-js release with `global.clientInfo`. */
const CLIENT_INFO_SINCE = [2, 120] as const;

/**
 * `{ via: "permdock/<version>" }` for the generated Supabase clients, unless
 * the project already installs a supabase-js older than 2.120, whose types
 * reject `clientInfo`. Without one, the install line adds the latest release.
 */
export function presetClientInfo(
  cwd: string,
): Readonly<Record<string, string>> | undefined {
  const version = installedSupabaseJs(cwd);
  if (version !== undefined) {
    const [major = 0, minor = 0] = version.split(/[.+-]/u, 2).map(Number);
    const [sinceMajor, sinceMinor] = CLIENT_INFO_SINCE;
    if (major < sinceMajor || (major === sinceMajor && minor < sinceMinor)) {
      return undefined;
    }
  }
  return { via: `permdock/${cliVersion()}` };
}

/**
 * Writes the preset's owned files into `cwd` and lists what to install. An
 * existing file is kept unless `force` is set, so `init` never overwrites code
 * the application already changed. It installs nothing and calls no network:
 * the package manager and shadcn commands are printed for the person to run.
 */
export function runInit(options: InitOptions): CommandResult {
  const preset =
    typeof options.preset === "string"
      ? decoded(options.preset, "init")
      : resolvePreset(options.preset);
  const clientInfo = presetClientInfo(options.cwd);
  const generated = generatePreset(preset, {
    ...(options.src === undefined ? {} : { src: options.src }),
    ...(clientInfo === undefined ? {} : { clientInfo }),
  });
  const writes = generated.files.filter(
    (file) =>
      options.force === true || !existsSync(join(options.cwd, file.path)),
  );
  const written = writes.map((file) => file.path);
  const kept = generated.files
    .filter((file) => !writes.includes(file))
    .map((file) => file.path);
  const dryRun = options.dryRun === true;
  applyFiles(
    options.cwd,
    writes.map((file) => ({ path: file.path, text: file.contents })),
    { dryRun },
  );
  const install = addLine(options.agent, generated.dependencies);
  const installDev = addLine(options.agent, generated.devDependencies, {
    dev: true,
  });
  const shadcn =
    generated.recipes.length === 0
      ? null
      : `npx shadcn@latest add ${generated.recipes.join(" ")}`;
  const next: NextStep[] = [
    { command: install, when: "to add the dependencies the files import" },
    {
      command: installDev,
      when: "to let the permdock CLI load the TypeScript files",
    },
    ...(shadcn === null
      ? []
      : [{ command: shadcn, when: "to add the @permdock UI recipes" }]),
    {
      command: "npx permdock collect",
      when: "to write permissions.catalog.json, which doctor and generate read",
    },
    ...(preset.backend === "supabase"
      ? [
          {
            command: "npx permdock generate",
            when: "to write the RLS, the access token hook and its wrappers into supabase/",
          },
        ]
      : []),
    {
      command: "npx permdock doctor",
      when: "after the install, to check the policy and the wiring",
    },
  ];
  const data: InitReport = {
    preset: generated.code,
    written,
    kept,
    dryRun,
    install,
    installDev,
    shadcn,
    docs: generated.docs,
  };
  const lines = [
    `Preset ${generated.code} (${preset.archetype}, ${preset.framework}, ${preset.auth}, ${preset.backend})${dryRun ? " — dry run, nothing written" : ""}`,
    "",
    ...written.map((path) => `  ${dryRun ? "would write" : "wrote"} ${path}`),
    ...kept.map((path) => `  kept ${path} (exists; --force overwrites)`),
    "",
    "Next:",
    ...next.map((step) => `  ${step.command}`),
    "",
    `Read: ${generated.docs.map((page) => `https://permdock.com${page}`).join(", ")}`,
    `Edit this preset: ${CREATE_URL}?preset=${generated.code}`,
  ];
  return { code: 0, output: `${lines.join("\n")}\n`, data, next };
}

/** `permdock preset decode|url <code>`: what a code holds, or its builder link. */
export function runPreset(
  action: "decode" | "url",
  code: string,
): CommandResult {
  const command = `preset ${action}`;
  const preset = decoded(code, command);
  const url = `${CREATE_URL}?preset=${encodePreset(preset)}`;
  if (action === "url") {
    return { code: 0, output: `${url}\n`, data: { url } };
  }
  const rows = Object.entries(preset).map(
    ([key, value]) =>
      `  ${key.padEnd(12)} ${Array.isArray(value) ? nonEmptyOr(value.join(", "), "none") : String(value)}`,
  );
  return {
    code: 0,
    output: `${[...rows, "", `  permdock init ${presetFlags(preset).join(" ")}`].join("\n")}\n`,
    data: preset,
  };
}
