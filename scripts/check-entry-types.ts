/**
 * Type-checks every published `permdock` entry point from its built
 * declarations with `skipLibCheck: false`, as a consumer with full declaration
 * checking sees them. An error in PermDock's own declarations fails; an error
 * inside another package's declarations is printed and does not fail, because
 * only that package can fix it.
 *
 * node scripts/check-entry-types.ts # the catalog TypeScript node
 * scripts/check-entry-types.ts --typescript 7.1.0-beta # through pnpm dlx
 *
 * Needs `pnpm --filter permdock build` first.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const PACKAGE = join(ROOT, "packages", "permdock");
/** Under `packages/permdock` so the entries resolve its peers, and gitignored. */
const OUT = join(PACKAGE, "tmp", "entry-types");

/** Errors other packages own, with the upstream issue that tracks each. */
const KNOWN: readonly {
  readonly package: string;
  readonly file: string;
  readonly code: string;
  readonly upstream: string;
}[] = [
  {
    package: "/@supabase/auth-js/",
    file: "/webauthn.dom.d.ts",
    code: "TS2430",
    upstream:
      "supabase/supabase-js#2974 (https://github.com/supabase/supabase-js/issues/2974), fix in PR #2629 (https://github.com/supabase/supabase-js/pull/2629)",
  },
];

type Diagnostic = {
  readonly file: string;
  readonly code: string;
  readonly text: string;
};

function typescriptVersion(): string | undefined {
  const index = process.argv.indexOf("--typescript");
  return index === -1 ? undefined : process.argv[index + 1];
}

function entries(): readonly string[] {
  // SAFETY: the package manifest is ours and always has an exports map.
  const manifest = JSON.parse(
    readFileSync(join(PACKAGE, "package.json"), "utf8"),
  ) as { readonly exports: Readonly<Record<string, unknown>> };
  return Object.keys(manifest.exports)
    .filter((path) => {
      const target = manifest.exports[path];
      return typeof target === "object" && target !== null && "types" in target;
    })
    .map((path) => (path === "." ? "permdock" : `permdock/${path.slice(2)}`));
}

function write(specifiers: readonly string[]): string {
  mkdirSync(OUT, { recursive: true });
  writeFileSync(
    join(OUT, "entries.ts"),
    `${specifiers.map((specifier, index) => `export type * as entry${String(index)} from "${specifier}";`).join("\n")}\n`,
  );
  const config = join(OUT, "tsconfig.json");
  writeFileSync(
    config,
    `${JSON.stringify(
      {
        compilerOptions: {
          strict: true,
          module: "nodenext",
          moduleResolution: "nodenext",
          target: "es2024",
          lib: ["ES2024", "DOM", "DOM.Iterable"],
          types: ["node"],
          noEmit: true,
          skipLibCheck: false,
        },
        files: ["entries.ts"],
      },
      null,
      2,
    )}\n`,
  );
  return config;
}

function run(config: string, version: string | undefined): string {
  const result =
    version === undefined
      ? spawnSync(
          join(PACKAGE, "node_modules", ".bin", "tsc"),
          ["-p", config],
          { cwd: PACKAGE, encoding: "utf8" },
        )
      : spawnSync(
          "pnpm",
          ["dlx", `--package=typescript@${version}`, "tsc", "-p", config],
          { cwd: PACKAGE, encoding: "utf8" },
        );
  if (result.error !== undefined) {
    throw result.error;
  }
  if (result.status !== 0 && !/error TS\d+/u.test(result.stdout)) {
    throw new Error(
      `tsc exited ${String(result.status)} without diagnostics:\n${result.stdout}${result.stderr}`,
    );
  }
  return result.stdout;
}

function diagnostics(output: string): readonly Diagnostic[] {
  const out: Diagnostic[] = [];
  for (const line of output.split("\n")) {
    const match = /^(.+?)\(\d+,\d+\): error (TS\d+): /u.exec(line);
    if (match !== null) {
      out.push({
        file: join(PACKAGE, match[1] ?? ""),
        code: match[2] ?? "",
        text: line,
      });
    } else if (line.startsWith(" ") && out.length > 0) {
      const last = out.pop();
      if (last !== undefined) {
        out.push({ ...last, text: `${last.text}\n${line}` });
      }
    }
  }
  return out;
}

/**
 * Prints the errors other packages own, counted per package, and the known
 * ones.
 */
function reportUpstream(upstream: readonly Diagnostic[]): void {
  if (upstream.length === 0) {
    return;
  }
  const packages = new Map<string, number>();
  for (const item of upstream) {
    const name =
      /node_modules\/((?:@[^/]+\/)?[^/]+)\/(?!.*node_modules\/)/u.exec(
        item.file,
      )?.[1] ?? item.file;
    packages.set(name, (packages.get(name) ?? 0) + 1);
  }
  process.stdout.write(
    `${String(upstream.length)} error(s) in other packages' declarations, reported only:\n`,
  );
  for (const name of [...packages.keys()].toSorted()) {
    process.stdout.write(`  ${name}: ${String(packages.get(name))}\n`);
  }
  for (const item of upstream) {
    const known = KNOWN.find(
      (entry) =>
        entry.code === item.code &&
        item.file.includes(entry.package) &&
        item.file.endsWith(entry.file),
    );
    if (known !== undefined) {
      const [first = item.text] = item.text.split("\n");
      process.stdout.write(
        `  known: ${first}\n    tracked in ${known.upstream}\n`,
      );
    }
  }
}

function main(): number {
  if (!existsSync(join(PACKAGE, "dist", "index.d.ts"))) {
    process.stderr.write("run pnpm --filter permdock build first\n");
    return 2;
  }
  const version = typescriptVersion();
  const specifiers = entries();
  const found = diagnostics(run(write(specifiers), version));
  const label = `TypeScript ${version ?? "from the catalog"}`;
  reportUpstream(found.filter((item) => item.file.includes("/node_modules/")));
  const own = found.filter((item) => !item.file.includes("/node_modules/"));
  if (own.length > 0) {
    process.stdout.write(
      `${String(own.length)} error(s) in PermDock's declarations under ${label}:\n`,
    );
    for (const item of own) {
      process.stdout.write(`packages/permdock/${item.text}\n`);
    }
    return 1;
  }
  process.stdout.write(
    `${String(specifiers.length)} entry points type-check with skipLibCheck: false under ${label}\n`,
  );
  return 0;
}

process.exitCode = main();
