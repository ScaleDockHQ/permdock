# 0087. workflow 5.9.0 is the catalog pin, with exact trust excludes for four Vercel packages

- Status: accepted
- Date: 2026-12-06
- Amends: [0073](./0073-eve-1-2-0-ai-chat-floors-and-release-age.md) and [0074](./0074-better-supabase-0-81-0-floor-and-release-age.md) (the `workflow` 5.4.0 hold)

## Context

0073 and 0074 held `workflow` at 5.4.0 because 5.5.0 and later fail `trustPolicy: no-downgrade`. From 5.5.0, `@workflow/core` and `@workflow/world-vercel` ask for `@vercel/functions ^3.11.1`, which resolves to 3.12.1. On 2026-12-06, `pnpm install --lockfile-only` with `workflow` 5.9.0 failed on exactly four packages, each a "high-risk trust downgrade": `@vercel/functions@3.12.1`, `@vercel/oidc@5.0.1`, `@vercel/cli-config@0.4.0` and `@vercel/cli-exec@1.1.0`. Each is published by GitHub Actions through an npm trusted publisher from the `vercel/vercel` repository, with no provenance attestation. Vercel builds these releases from a private repository, so npm cannot attach provenance ([vercel/vercel#17408](https://github.com/vercel/vercel/issues/17408), [#17793](https://github.com/vercel/vercel/issues/17793)). Every `workflow` and `@workflow/*` release carries provenance.

The hold cost three workarounds for `@workflow/nest` 5.1.6, whose Nest and SWC peers were required ([vercel/workflow#4623](https://github.com/vercel/workflow/issues/4623)). It also cost a `better-supabase>workflow` peer rule, because better-supabase 0.87.0 and later peer on `workflow >=5.8.0`.

## Decision

- The catalog pins `workflow` 5.9.0, the newest release older than `minimumReleaseAge`.
- `trustPolicyExclude` lists `@vercel/cli-config@0.4.0`, `@vercel/cli-exec@1.1.0`, `@vercel/functions@3.12.1` and `@vercel/oidc@5.0.1`, those versions only. `trustPolicy` stays `no-downgrade`, and `minimumReleaseAge` and `trustPolicyIgnoreAfter` are unchanged.
- The `packageExtensions."@workflow/nest"` entry, the `@swc/cli` override and the `"@nestjs/core>@nestjs/common"` and `"better-supabase>workflow"` peer rules are removed. `@workflow/nest` 5.2.0 marks its peers optional, and 5.9.0 meets better-supabase's floor.

## Consequences

Drop `@vercel/cli-config@0.4.0` after 16:01 UTC on 2026-12-12 and the other three after 00:56 UTC on 2027-01-02, when `trustPolicyIgnoreAfter` stops checking them. A later `workflow` bump that resolves a newer Vercel package without provenance needs the same exact entry, with its date. `allowBuilds."@swc/core": false` stays, because `@workflow/builders` still installs SWC.

On 2026-12-13 the catalog moved to `workflow` 5.10.1 with the same kind of exact entries, adding `@vercel/oidc@5.0.2` and `@vercel/cli-config@0.5.0` (drop after 15:40 UTC on 2027-01-06), and `@vercel/detect-agent@2.0.0` and `@vercel/firewall@2.0.0` (drop after 01:12 and 01:14 UTC on 2027-01-10). `@vercel/cli-config@0.4.0` left the list once its date passed.

## Alternatives considered

- Wait until 2027-01-02: the Nest workarounds and the peer rule would stay four more weeks, and a newer `@vercel/functions` release would move the date again.
- Exclude `@vercel/functions` and the others by name: every future release would skip the trust check, including one from a compromised publisher.
