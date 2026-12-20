# AGENTS.md: maintainer guide for PermDock

Maintainer guide. Consumer skills live in `packages/permdock/skills/` (`npx skills add ScaleDockHQ/PermDock`); never mix consumer and maintainer text. `CLAUDE.md` is `@AGENTS.md` only.

Brief: `PRODUCT.md`. Rationale: `apps/docs/content/docs/` (`index.mdx`, `getting-started/naming.mdx`, `security/threat-model.mdx`). Node 26, pnpm 12.18.0 (`devEngines`), TS 7. Non-`v1` wire formats: `snapshot-v3.json`, `catalog-v2.json`, `cli-result-v2.json`, `cli-commands-v2.json`, `supabase-manifest-v2.json`.

## Layout and guides

- `packages/permdock/` (`src/`, `schemas/`, `skills/`); private `packages/{typescript-config,next-config,ui}`.
- `apps/{marketing,docs}/`, `apps/examples/<name>/`, `tests/{types,integration,runtimes,bundle}`, `scripts/`, `docs/{agents,decisions}/`.

Rules (`.agents/rules/*.mdc`): always-on `git-workflow.mdc` and `writing.mdc`; scoped rules (including `architecture.mdc`) and change checklist in [`docs/agents/rules-index.md`](./docs/agents/rules-index.md). Also see [`docs/agents/README.md`](./docs/agents/README.md), [`docs/decisions/README.md`](./docs/decisions/README.md) and [`docs/agents/pnpm-catalog.md`](./docs/agents/pnpm-catalog.md).

## Commands

Full list: [`docs/agents/commands.md`](./docs/agents/commands.md).

Update `typescript` and `oxlint-tsgolint` in one commit. Keep `ts59` and `ts6` pinned for [compatibility tests](./docs/agents/typescript-7-1.md).

```bash
pnpm agent:check --plan [paths...] # impact plan
pnpm agent:check [paths...]        # fast local checks
pnpm check && pnpm check:affected  # static gates (local / vs origin/main)
pnpm test:changed                  # affected unit tests
pnpm build && pnpm size && pnpm knip && pnpm docs:drift
pnpm run doctor                    # PermDock doctors (keep `run`)
```

UI: `pnpm exec portless list`, reuse a route (never stop/prune Portless), check with `agent-browser` (`docs/agents/portless.md`, `docs/agents/agent-browser.md`).

## Hard rules

- Run `supabase config validate` after editing `supabase/config.jsonc`; use `--yes` or `--remote` writes only with approval.
- Never discard others' uncommitted work. Fix the code, not the test.
- Read installed docs (`node_modules/next/dist/docs`, `turbo/docs`) before configuring them.
- Never lower `minimumReleaseAge`; exact pins from `pnpm view`.
- Never commit secrets, expose in `NEXT_PUBLIC_*`, or set `AI_GATEWAY_API_KEY` / provider keys (Vercel OIDC).
- Few normal PRs (no drafts), Conventional Commits, never merge unasked (`.agents/rules/git-workflow.mdc`). Public API changes need an RFC-lite issue; tests precede evaluation changes.

## Invariants

Full text: `.agents/rules/invariants.mdc`. Breaking one blocks merge.

1. Fail-closed; `can()` never throws; outcomes: `granted`, `denied`, `approval-required`.
2. Deny overrides allow.
3. No string keys in public API (references only; `.key`/`.scope` on wire).
4. Frozen JSON leaves `{ key, resource, action, scope, meta }`.
5. Identity by `key`, not object identity.
6. Portable-first conditions (evaluator, JSON, ORM/RLS) or `portable: false`.
7. Immutable, request-scoped core; no mutable module state or `AsyncLocalStorage`.
8. No server imports in client entries (`tests/bundle`).
9. Boundary-validate HTTP bodies, tool args, client `refresh` and model output.
10. Prototype-safe, no eval.
11. Never emit `service_role` or trust model subject/actor; bound approval tokens, distinct approvers.
12. Runtime deps: `@standard-schema/spec` only; CLI/test out of runtime (`oxc-parser`, `pgsql-parser`, `libpg-query` CLI-only, decision 0077).
13. Upstream auth only; no token verification or untrusted identity reads in core.
14. Public names follow `.agents/rules/naming.mdc`.
15. Cloud is optional and off the decision path; in-process defaults everywhere.

## Turbo agent guidance

Keep the `turbo` block below last and verbatim; authored text under 6 KiB (`pnpm docs:drift`).

<!-- BEGIN:turborepo-agent-rules -->

# This is NOT the Turborepo you know

Turborepo configuration, task behavior, and CLI commands can vary between installed versions and may differ from your training data. Resolve the `turbo` package from this file's directory or relevant workspace; in monorepos, it may not be visible from the repository root. For example, run `node -p "require.resolve('turbo/package.json')"` from a workspace that depends on `turbo`.

Read `docs/README.md` inside that installed package first, then read the relevant pages from its `docs/` directory before changing Turborepo configuration or commands. Heed deprecation notices. These bundled docs match the installed package version and are available without network access.

This block is written and re-added by `turbo` before repository-scoped commands when an AI agent is detected. In the Turborepo source repository, its template is defined in `crates/turborepo-cli/src/cli/agent_guidance.rs`. Removing the managed block while updates are enabled means a later qualifying invocation will add it again. Set `"agentGuidance": true` in the root `turbo.json` or `turbo.jsonc` to opt in; this does not remove an existing block. Keep the block committed with your work to avoid an uncommitted change on the next agent invocation.
<!-- END:turborepo-agent-rules -->
