## What

<!-- One or two sentences a user would understand: the entry, identifier, command or page, and the behaviour change. Link the RFC issue for public API changes. -->

## Verify

<!-- Commands a reviewer can run and what they print, or the test that covers it. -->

```bash
pnpm verify
```

## Checklist

- [ ] `pnpm verify` passes
- [ ] Every `fix:` PR adds or updates a regression test for the failure mode (or documents `No-test-reason:` in the commit body)
- [ ] User-visible change has a changeset (`pnpm changeset`); CI-only changes do not
- [ ] A dependency bump that adds, moves or clears a prerelease updates "Pre-release pins" in `docs/agents/pnpm-catalog.md` (and `docs/decisions/0018-blocked-majors.md` for a held major)
- [ ] A new env key is in the app's `env.ts`, `.env.example`, `turbo.json` and Vercel; secrets are not `NEXT_PUBLIC_*`
- [ ] Rows in `AGENTS.md` "When you change X" and `.agents/rules/change-checklist.mdc` that match this change are done (docs page, `meta.json`, skill, example, tests)
- [ ] No invariant in `.agents/rules/invariants.mdc` is broken
- [ ] Docs changes pass `pnpm docs:drift`
- [ ] Prose follows `.agents/rules/writing.mdc`
