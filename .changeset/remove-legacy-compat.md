---
"permdock": minor
---

Breaking: removes old upgrade and compatibility paths, and moves the Supabase manifest to v2.

- **Release codemods removed.** `permdock codemod 0.17`, `0.26` and `0.31` (and its `0.32` alias) are gone, with the 0.5 CLI rename hints. `permdock codemod` keeps `config --prune`, `manager-chain`, `bsb-access-tags` and `bsb-action-keys`, and any other name is a usage error. Run a release codemod with permdock 0.40 before upgrading. Its positionals are now `<codemod> [dir...]`.
- **catalog-v1 is no longer read.** `codemod 0.26` was the only reader; rewrite a stored catalog-v1 document with 0.40 first.
- **Approval shapes are closed.** A stored approval in the catalog, a pushed policy or an approval request's `approvers` must match the approval schema, which now sets `additionalProperties: false`. A record with `mode: 'any' | 'all' | 'sequential'` or a boolean `distinct` still fails closed, now through that validation instead of a pre-0.17 special case.
- **Supabase manifest v2.** The manifest is wire format `version: 2` (`schemas/supabase-manifest-v2.json`). `hook.activeFrom`, `names`, `fixtureRoles`, `requires`, `rls.customRoles`, `rls.tableReads`, `rls.sharedFunctions`, `rls.tenantPureHelpers` (with `keyPosition`) and `rls.permissionFilters` are required, and the list fields are written as `[]` when empty. `parseSupabaseManifest` and `authorizationProvider` refuse a v1 manifest; run `permdock supabase inspect --out` to rewrite `permdock.manifest.json`. A v1 manifest the Cloud still holds fails to parse until it is pushed again.
- **One OpenAPI permission extension.** `permdock openapi annotate --routes --write-spec` writes `x-permdock-permissions` and `x-permdock-enforcement`, the names `emit` writes, and `x-permdock-oauthScopes` instead of `x-authorization` and `x-oauth-scopes`. `operationPermissionsFromOpenApi` and `openapi annotate --doc` no longer read either old name: an operation that still carries it is left out, so a gate denies it, and `--doc` reports `operation-removed-extension` with the replacement.
- **Preset choices.** The `retired` field of `Choice` is removed.

| Old                                                            | New                                                                        |
| -------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `permdock codemod 0.17` / `0.26` / `0.31` / `0.32`             | none: run it with permdock 0.40                                            |
| `permdock codemod <version> [paths...]`                        | `permdock codemod <codemod> [dir...]`                                      |
| catalog-v1 read by `codemod 0.26`                              | none: rewrite with permdock 0.40                                           |
| `approvers: { mode: 'sequential', stages }`                    | `approvers: { combine: 'sequential', stages }`                             |
| `approvers: { distinct: true }`                                | `approvers: {}` (`mode` defaults to `'authorize'`)                         |
| `approvers: { distinct: false }`                               | `approvers: { mode: 'confirm' }`                                           |
| `"$schema": ".../supabase-manifest-v1.json"`, `"version": 1`   | `"$schema": ".../supabase-manifest-v2.json"`, `"version": 2`               |
| `x-authorization: post.create`                                 | `x-permdock-permissions: [post.create]`                                    |
| `x-authorization: { permission: post.create, check: handler }` | `x-permdock-permissions: [post.create]`, `x-permdock-enforcement: handler` |
| `x-oauth-scopes: [posts:write]`                                | `x-permdock-oauthScopes: [posts:write]`                                    |
| `x-authorization: handler`                                     | `x-permdock-enforcement: handler`                                          |
| `Choice.retired`                                               | none                                                                       |
