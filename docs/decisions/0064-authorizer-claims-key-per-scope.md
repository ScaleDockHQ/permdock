# 0064. The better-supabase authorizer serialises a claims object once per request scope

- Status: accepted
- Date: 2026-11-08

## Context

`authorizer()` in `permdock/better-supabase` keys the instance it shares across checks as `permdock:authorizer:` plus `canonicalJson([claims, tenant, intent])`. Every check serialised the whole claims object, memberships included. At 150 memberships that is 0.09 ms of a 0.38 ms `evaluate`, and 9.3 ms of the 13.9 ms a batch of 100 checks took (`packages/permdock/tests/bench/surfaces-perf.json`).

The key is security-relevant: it decides which checks share one instance, and an instance holds the subject built from the claims. A key that ignored a field of the claims could hand one caller another caller's instance.

## Decision

- The key text does not change. It is still the canonical JSON of `[claims, tenant, intent]`, covering every claim.
- The canonical text of a claims object is kept per scope: the runtime `memo` better-supabase passes for one request, or one `evaluations` call. A later check in the same scope that passes the same object reads the kept text.
- Nothing is kept across scopes, and the cache is a `WeakMap` keyed by the scope object, so it ends with the request.
- A claims object is read as the verified token payload and is not mutated while a request scope is open. A mutation inside a scope does not change the key of that scope. A later request starts a new scope and reads the object as it is then; `tests/better-supabase/authorizer.test.ts` asserts both.

## Consequences

- A check after the first in a scope costs the key of `tenant` and `intent` only: 100 checks at 150 memberships ran in 6.4 ms instead of 12.7 ms.
- Code that mutates claims between two checks of one request gets the first check's key for the second. better-supabase does not.

## Alternatives considered

- Key on `sub`, `authz_ver` and `session_id`: two tokens of one user with the same version but a different `memberships` claim, such as a stale and a fresh token, would share an instance.
- A process-wide `WeakMap` from claims object to text: a claims object mutated between requests would keep a stale key.
- A faster `canonicalJson`: a rewrite with loops and no intermediate arrays measured 0.093 to 0.076 ms, which is not enough.

## Addendum, 2026-12-08: the session key of better-supabase 0.100.0

better-supabase 0.100.0 passes `runtime.sessionKey`, its `sessionCacheKey` of the session snapshot: user id, Auth session id and authorization version. When it is a non-empty string and the request carries claims, the key is `permdock:authorizer:[session:<canonical JSON of [sessionKey, sub, act, iat]>,<tenant>,<intent>]`, and no claims object is serialised.

- The key still lives only in the runtime `memo` or in the map of one `evaluations` call. It is never a key across requests.
- `sub`, `act` and `iat` come from the claims of the check. `act` keeps an agent run apart from the user's own checks, and `iat` keeps two tokens of one session apart, which is the case the first alternative above names.
- A request without claims, a release that sends no `sessionKey`, an API key and a support session use the canonical claims text as before.
- `tests/better-supabase/authorizer-session.test.ts` asserts each line.
