# Task: add or change an agent adapter option

A repeatable task for verifying changes inside an agent adapter (`packages/permdock/src/mcp` or `packages/permdock/src/a2a`) behind the shared agent kit.

## Goal

Add or update a single typed option on `createPermDock` in `packages/permdock/src/mcp` (or `packages/permdock/src/a2a`) that adjusts fail-closed refusal or actor handling while keeping every runtime import inside the adapter's own folder or `../agent/kit.ts`.

## Constraints

- Runtime imports from outside the adapter's own folder go through `packages/permdock/src/agent/kit.ts` only; never import `../core/*`, `../server/*` or another adapter directly for values. Type imports stay free.
- Keep `packages/permdock/src/mcp` and `packages/permdock/src/a2a` free of Node built-ins and CLI imports (invariant 12).
- Every public function and exported type satisfies `isolatedDeclarations` and carries no `as T` without a `// SAFETY:` comment.
- Fail closed on invalid or missing inputs (invariant 1) and never trust model-supplied subjects or actors (invariants 11 and 13).
- Update the adapter's own tests under `packages/permdock/tests/mcp` (or `packages/permdock/tests/a2a`) with at least one positive case and one fail-closed case.

## Independent acceptance checks

Run all commands from the repository root after making the change:

```bash
pnpm build
pnpm agent:check --plan packages/permdock/src/mcp/create.ts
pnpm --filter permdock lint
pnpm --filter permdock exec vitest run tests/mcp tests/a2a tests/package/runtime-imports.test.ts tests/invariants/01-fail-closed.test.ts tests/invariants/11-service-role-and-approvals.test.ts
pnpm typecheck:entries
pnpm size
pnpm knip
```

## Pass criteria

- `pnpm --filter permdock lint` passes with `kitBoundary` enforced for `mcp` and `a2a`.
- Every selected unit and invariant test passes with no skipped or focused cases.
- `pnpm typecheck:entries` passes with `skipLibCheck: false`.
- `pnpm size` reports every entry within 1% of its baseline (or a justified baseline update accompanies the commit).
- `pnpm knip` reports no unused exports or files.
