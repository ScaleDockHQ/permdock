# Policy options and CLI starting points

Owning pages: [policies](https://permdock.com/docs/concepts/policies), [decisions](https://permdock.com/docs/concepts/decisions), [CLI](https://permdock.com/docs/cli).

## Usage limits

A `limit: { count, per }` grant needs `limits: limits(memoryLimitStore())` (or `limits(store)` over the app's `LimitStore`) on `createPermDock`; without it the grant denies with `limit-unavailable`. `can` never consumes a unit: a mutation that spends one calls `decide` or `assert`.

- `by` picks what the count belongs to: `'principal'` (default), `'actor'`, `'credential'`, `'bot'` (the id of a verified Web Bot Auth signer) or `'client'` (`context.client`, set by the adapter's `context` hook from a verified server fact such as an IP prefix the server chooses, never a client-controlled header). A call without that fact denies with `limit-unavailable`.
- `mode: 'soft'` keeps granting past the count with an `over-limit` obligation; `alertAt: 0.8` adds a `near-limit` warning.
- A granted decision carries `quota: { remaining, resetsAt }`. An exhausted hard limit answers `429` with `Retry-After` and `RateLimit` headers; for the header format, defer to the `ratelimit-headers` spec skill (`npx skills add ScaleDockHQ/scaledock-skills --skill ratelimit-headers`).
- Run `testLimitStore` from `permdock/testing` on a custom store.

## Hiding rows

On a resource whose ids must not confirm a row exists (a private repository, a patient record), set `disclosure: 'hide'`: a denied row then answers `404` like a missing one.

## Self resources

On a resource whose rows are principals (an account, a profile), set `self: true`: an instance check with no row (`can(permissions.account.update, undefined)`) reads the principal's own row, `{ id: principal.id }` under the resource's `id` field plus the active tenant on a tenant-partitioned resource. A row the caller passes is decided as given, and an anonymous subject has no row.

## Plan gates

Gate a paid feature with `to: [roles.admin, plans.pro]` (an array is an intersection). A held role without the plan is denied with `not-entitled`; the API answers `403` `/not-entitled` with `plans`, and `describe(decision)` returns `kind: 'upgrade'` with the same `plans` for an upgrade link.

On Supabase the database enforces the gate too: set `rls.plans` to `{ table, tenant, plan, expiresAt? }`, the app's table of the plans each tenant holds, and declare every name with `definePlans`; `permdock rls generate` then ANDs `tenants_with_plan('<name>')` into the grant. A plan in `definePlans` may set `default: true` and `excludedBy: ['suspended']`, so every tenant holds it unless an excluding plan is active (honoured in process, in `grantedKeySets` and in `tenants_with_plan`). Without `rls.plans` a `plan()` grant fails generation, and doctor `PD164` flags a plan name `definePlans` does not declare.

Localise `describe` with `messages`. `messages.reasons` is a record per denial reason or a function `(reason, decision) => string | undefined` that also sees the denied decision; `undefined` keeps the reason code.

## Validity windows

Access that ends on a date (a contractor's engagement, a change freeze until launch) is `validFrom` / `validUntil` on the grant, an RFC 3339 string or an `Instant` such as a `Temporal.Instant`. Outside the window an allow denies with `inactive-grant` and a deny does not apply; `where()` and generated RLS drop it, and `simulate(checks, { now })` previews an instant (`now` is an `Instant`). A person's access ending is the membership's `expiresAt` (see the `permdock-tenancy` skill).

## Step-up

Hardware-key step-up is `to: assurance({ amr: ['hwk'], maxAge: 300 })` and renders `/step-up-required`.

## Transitions, field classes and tenant settings

- **Transitions and action classes.** Build state-transition actions with `transitions({ submit: { from: 'draft', class: 'lifecycle' } })` from `permdock`. `from` is published in `catalog-v2.json` and never evaluated by PermDock (enforce row state with `where`). `ofClass(permissions, 'money')` selects leaves by `meta.class`, and code `approvalPolicies` matches `classes` by the same name ([permissions](https://permdock.com/docs/concepts/permissions#state-transitions-and-action-classes)).
- **Field classes and public views.** Group sensitive columns on `resource(..., { fieldClasses: { pii: ['ssn'] }, publicFields: ['id', 'name'] })` and reveal them on a leaf with `meta.reveals: ['pii']`. Classed fields stay hidden in `pick`, `can(..., { field })`, `<table>_visible` and `<table>_mask` without a revealing leaf; `publicFields` emits `<table>_public` (`security_invoker`, granted to `anon` and `authenticated`). Doctor `PD169` flags anonymous reads without `publicFields` and `PD170` flags classed fields exposed publicly ([field security](https://permdock.com/docs/adapters/rls#field-security)).
- **Tenant setting references.** Compare against per-tenant settings with `tenant.settings.<key>` (imported as `tenant` from `permdock`), including as `cap: { field, max: tenant.settings.<key>, above }`. Provide `tenantSettings` (`memoryTenantSettingsSource` in process) to `getPermDock` / `createPermDock` and configure `rls.settings: { table, tenant?, key?, value? }` in RLS. An unset setting fails closed (a `cap` takes its `above` branch) ([conditions](https://permdock.com/docs/concepts/conditions#tenant-setting-references)).

## Bots and redaction

Hide fields from scrapers and AI agents with a deny on `bot()` that lists `fields`, and set the verdict from Vercel BotID with `context: () => botContext(checkBotId)` (`permdock/botid`, `checkBotId` from `botid/server`). A request with no verdict counts as a bot, so wire the context before adding the deny. `bot({ verified: false })` lets search engines through. Redact on the server with `pick`; on the client, `useRedaction(permission, row).visible(field)` says where to draw a placeholder. Never render the real value under a CSS blur: it is still in the page.

```ts
deny(permissions.profile.read, { to: bot(), fields: ["email", "phone"] });
```

`permdock generate --only rls` refuses a grant limited to `bot()`; enforce it in the application.

## Existing apps

Adopting PermDock in an app with its own keys, SQL helpers and tokens is a step-by-step guide ([existing apps](https://permdock.com/docs/getting-started/existing-apps)):

- Keep the app's keys. Map verbs such as `view` to SQL with `rls.actions`, and give colliding resources a distinct `name` on `resource()`.
- Put application-owned metadata in `meta.x`; PermDock carries it and never reads it (see App data below).
- Rename a key later with `definePermissions(tree, { renamed: { "old.key": "new.key" } })`. Remove the alias only when `permdock doctor` PD055 and PD056 are quiet; `permdock diff` reports the removal as the breaking `alias-removed`.
- Generate helpers beside legacy SQL with `rls.helpersOnly: true` and `rls.shims: true` and `permdock generate --only rls`, then rewrite policies with `permdock rls migrate`.
- `permdock rls migrate` and `rls import` need `pgsql-parser` 18 or later; the CLI names the installed version when it is older. A hook that should carry team ids sets `supabase.hook.teams: { table, user, team, tenant? }` and writes the `team_ids` claim within the same size budget as `memberships`.

## App data and app obligations

Owning page: [extend PermDock](https://permdock.com/docs/guides/extending).

- Type `x` with one Standard Schema per kind: `definePermissions(tree, { x: { permission, resource } })`, `defineRoles(tree, { x })`, `definePlans(tree, { x })`, `definePolicy(…, { x: { grant, membership } })`. Each schema validates synchronously. Invalid `x` in code throws; invalid `Membership.x` or custom-role `meta.x` from a source is dropped and the row stays.
- Describe a grant with `allow(p, { name, meta: { description, x } })`. It reaches `decision.matched`, decision events, snapshot grants and catalog grants, and stays out of the policy fingerprint.
- Steer code on a grant with `allow(p, { obligations: ['watermark', { name, detail }] })`, never on a deny. Read `{ kind: 'app', name, detail? }` from `decision.obligations` on a granted decision.
- Snapshots carry grant `meta`, membership `x` and every leaf's `meta` to the client: never put a secret in them.

## CLI starting points

- When the app already has an OpenAPI document and no definitions yet, start from `permdock openapi import --doc <doc> --out src/permissions.generated.ts --validator zod` and review each action's `meta.inferredFrom`.
- When the repo has Arazzo workflows, run `permdock arazzo check --doc <arazzo> --openapi <doc>`.
- When the app uses PermDock Cloud, add `permdock cloud push` to the deploy step after the deploy, with `PERMDOCK_CLOUD_URL` and `PERMDOCK_CLOUD_KEY` from CI secrets; pass `--manifest` with the `supabase inspect --out` file when the repo has one. A repo that builds from a Cloud project runs `permdock cloud pull --project <id>` with `PERMDOCK_CLOUD_TOKEN` before its checks instead. Locally, `permdock login` replaces both keys. The Cloud is optional and never on the decision path.
- `permdock skills install` copies these skills into the project's agent folders, writing a symlinked folder once through its target; `permdock skills install --check` in CI fails when the installed skills differ from the package version.
