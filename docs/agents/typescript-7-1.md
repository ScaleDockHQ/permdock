# TypeScript 7.1

The repository builds with TypeScript 7.1.2 and `oxlint-tsgolint` 7.1.2000. The floor stays where it was: `catalogs.ts59` (5.9.3) and `catalogs.ts6` (6.0.3) still type-check the published declarations in `tests/types/ts-5.9` and `tests/types/ts-6`, `packages/typescript-config/base.json` keeps `target` and `lib` at `es2025`, and the `engines` ranges did not move.

## The next bump

1. Pin `typescript` in the `catalog` of `pnpm-workspace.yaml` with `pnpm view typescript version`. Never lower the release-age gate to get it sooner.
2. Bump `oxlint-tsgolint` in the same commit (AGENTS.md, "When you change X"). Its major and minor follow TypeScript's.
3. Check every override and peer rule that names `typescript`. Today that is `"@sveltejs/kit>typescript": "7"` under `peerDependencyRules.allowedVersions`.
4. Leave `catalogs.ts59` and `catalogs.ts6` alone; decision 0002 forbids a global `typescript` override. Only `tests/types/ts-7` follows the catalog.
5. Run `pnpm check`, `pnpm --filter permdock test` and `typecheck:compat` in `tests/types/ts-5.9` and `tests/types/ts-6`. A new `oxlint-tsgolint` usually reports new findings; fix the code.
6. Run `pnpm typecheck:perf`, `pnpm size` and `pnpm cli:startup`, and put the before and after numbers in the commit. Compare instantiations by running both compilers on the same source with `tsc --noEmit --checkers 1 --extendedDiagnostics`, because the recorded counts can trail the source.

## What 7.1 changed here

- A type alias of an instantiated generic alias, such as `type Dock = PermDock<V>`, no longer lets `Dock extends PermDock<infer V>` infer `V`: 7.1 falls back to the constraint, `PolicyVocabulary`. 7.0, 6 and 5.9 infer `V`. Read a policy's vocabulary with `VocabularyOf<typeof policy>` instead, which every supported compiler infers.
- `fumadocs-typescript` 5.5.2 depends on `typescript` `~7.0.2`, so the lockfile keeps 7.0.2 for it alone.
- `svelte-kit sync` still cannot run on 7.1: `require("typescript")` exports only `version` and `versionMajorMinor`, and the new `typescript/sync` and `typescript/async` entry points have no `ts.sys`. Decision 0018 keeps `apps/examples/sveltekit` on 6.

## ES2026

7.1 makes the `es2026` target and library stable. The root `tsconfig.json` and `scripts/tsconfig.json` add the ES2026 libraries for tooling, which runs only on Node.js 26. They leave out `ES2026.Math`, because Node.js 26 does not ship `Math.sumPrecise`.

Moving `target` and `lib` in `packages/typescript-config/base.json` to `es2026` is a separate decision with its own pull request. It changes the emitted syntax and the runtimes PermDock supports, and needs the runtime matrix in `tests/runtimes` to pass on it first.
