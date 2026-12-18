# 0010. `vercel.json` bootstraps pnpm through Corepack

- Status: accepted
- Date: 2026-09-30

## Context

The standard `installCommand` is `pnpm install --frozen-lockfile --filter '{.}...'`. Vercel's bundled pnpm fails the root `devEngines` pnpm check, and Turborepo spawns `pnpm` for every task during the build.

## Decision

`installCommand` changes to the repository root (`cd ../..`), activates the `devEngines` pnpm version (`vercel.json` names it) with Corepack before the filtered install (`--filter <service>...`), and adds `--include-workspace-root`. Running from the root keeps both Vercel Services on the shared root `node_modules/.pnpm` virtual store instead of failing the second service with `ERR_PNPM_UNEXPECTED_VIRTUAL_STORE`. `buildCommand` puts a Corepack `pnpm` shim first on `PATH`, then runs `turbo run build --filter=<service>`.

## Consequences

Both commands are longer than the standard. Revisit when Vercel ships pnpm 12.8 or reads `devEngines`.

## Alternatives considered

- Vercel's bundled pnpm: it fails the `devEngines` check.
- Dropping `devEngines`: contributors could run another pnpm and rewrite the lockfile.
