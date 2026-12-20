# Task: policy decision and wrapper parity change

A repeatable task for verifying changes that touch `PermDock` decision paths, `wrapPermDock`, `PdpPermDock` or internal capability forwarding.

## Goal

Change a decision or listing behaviour in `packages/permdock/src/core/` (or a wrapper built on `wrapPermDock` / `packages/permdock/src/pdp/create.ts`) and ensure wrapped instances, derived instances (`tenant()`, `team()`, `within()`, `derive()`, `simulate()`) and snapshot instances preserve exact parity and fail-closed behaviour.

## Constraints

- Internal capability forwarding goes through the shared helper in `packages/permdock/src/core/internals.ts`; wrappers never read or attach `Symbol.for("permdock.internals")` directly.
- Internal consumers depend on the narrowest internals slice they need (`decide`, `list` or `derive`) while keeping the public `PermDock<V, N>` type backward-compatible.
- Snapshot instances (`fromSnapshot`), whether raw or wrapped, carry no server internals and deny internal-only checks with `unsupported`.
- Keep every library source file under 1,000 code lines.
- Preserve invariants 1 (fail-closed), 2 (deny overrides allow), 7 (immutable request-scoped instances) and 15 (hosted stores never decide).

## Independent acceptance checks

Run all commands from the repository root after making the change:

```bash
pnpm build
pnpm agent:check --plan packages/permdock/src/core/internals.ts packages/permdock/src/core/wrap.ts packages/permdock/src/pdp/create.ts
pnpm --filter permdock lint
pnpm --filter permdock exec vitest run tests/core/wrapper-parity.test.ts tests/pdp tests/invariants/01-fail-closed.test.ts tests/invariants/02-deny-overrides.test.ts tests/invariants/07-immutable-instances.test.ts tests/invariants/15-cloud-optional.test.ts
pnpm typecheck:entries
pnpm size
pnpm knip
```

## Pass criteria

- Wrapped and unwrapped instances agree on every decision, listing and free-function check across `tenant()`, `team()`, `within()`, `derive()` and `simulate()`.
- Wrapped snapshot instances deny internal-only free functions with `unsupported` and never throw.
- Every lint, invariant, entry-type, bundle-size and Knip check passes.
