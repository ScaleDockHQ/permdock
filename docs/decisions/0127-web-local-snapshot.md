# 0127. `permdock/react` exports `localSnapshot` for apps with no server

- Status: accepted
- Date: 2027-01-02
- RFC: [#616](https://github.com/ScaleDockHQ/permdock/issues/616)

## Context

A browser app whose only backend is Postgres under row security has no server to issue a snapshot. `localSnapshot` builds one from rows the client can read, but only `permdock/react-native` exported it, and it listed the active tenant only.

## Decision

- `permdock/react` exports `localSnapshot`, `buildLocalSnapshot`, `parseLocalSnapshotManifest` and their types. The implementation moves to `src/client/`; `permdock/react-native` keeps its exports.
- `localSnapshot({ tenants: "all" })` lists every tenant with a live membership, with one `assignable` entry each. `tests/react-native/local.test.ts` holds it to `snapshot({ tenants: "all" })` on the server.
- The web provider gets no `source` prop. `snapshotPromise`, `fetchSnapshot` and `refreshOn` already cover the first read, a re-read and the trigger.
- `permdock/react/lazy` does not export it. The export moved shared chunks and raised that entry's initial download from 17,413 to 19,359 bytes gzip for every app that uses it.

## Consequences

The manifest is public: it names roles, permissions and portable conditions. The snapshot is a UI hint, and row security decides each request. `PermDockProvider`, `usePermission` and `localSnapshot` are 30,986 bytes gzip, 2,180 more than without `localSnapshot`.

## Alternatives considered

- `definePermDock(...).fromClient(client)` in the browser: it works, but the bundle then holds the policy, the policy builder and the full evaluator.
- A `permdock/local` entry: one more entry for a function that tree-shakes out of `permdock/react`.
