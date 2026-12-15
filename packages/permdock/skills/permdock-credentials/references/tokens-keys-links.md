# Tokens, API keys and share links

Owning pages: [JWT adapter](https://permdock.com/docs/adapters/jwt), [authentication](https://permdock.com/docs/concepts/authentication), [API keys](https://permdock.com/docs/concepts/credentials), [link capabilities](https://permdock.com/docs/concepts/capabilities).

## Access tokens — `permdock/jwt`

```ts
import { jwtSubjectResolver } from "permdock/jwt";

// One resolver per issuer for the life of the process: it caches Discovery and the JWKS.
const resolve = jwtSubjectResolver({
  discovery: "https://issuer.example.com",
  audience: "https://api.example.com",
});

const subject = await resolve(token, request);
```

`subjectFromJwt(token, options)` takes the same options but builds a new verifier per call, so each call fetches Discovery and the JWKS again. Use it for a one-off check such as a CLI or a test.

- Prefer `discovery: '<issuer>'` over a hand-copied `jwks` URL. Set `audience` to the resource identifier. Write algorithms as `Ed25519`, `ES256` or `PS256`; never `EdDSA`, `none` or `RSA1_5`.
- Keep the default `accept: 'access-token'`, so an ID token never authorises an API call.
- `jose` is an optional peer. A failure is the anonymous subject, never a throw; the cause is reported through `on('auth')`. A claimed `act` chain that does not nest is anonymous with cause `invalid-chain`.
- When the app already called RFC 7662 or RFC 9767 introspection, pass the response JSON to `subjectFromIntrospection`. `active` other than `true` is anonymous, and the HTTP call stays the app's.
- In CI, `subjectFromCiOidc(jwt, { provider: 'github', audience })` returns a `workload` principal, never a user. On Vercel, `subjectFromVercelOidc(jwt, { audience })` verifies `VERCEL_OIDC_TOKEN` or the `x-vercel-oidc-token` header; grant on `principal.owner` and `principal.project` (team and project ids), not the slugs in `sub`. Behind Vercel Passport, `subjectFromVercelPassport(request, { team, projectId, environment, groupRoles })` reads `x-vercel-oidc-passport-token` and returns a `user`; it requires `typ: "passport"` and your project and environment, and never trusts `@vercel/passport`'s development identity.
- Between services, `subjectFromJwtSvid(jwt, { trust, audience })` reads a SPIFFE JWT-SVID and `subjectFromWimse(request, { trust, origin })` a WIMSE Workload Identity Token with its proof. Build `trust` once with `workloadTrust({ trustDomains })`. Both return a `workload` principal without roles; set `origin` or `audience` from configuration, never from `Host`.
- For a wallet credential, `verifyPresentation(vpToken, { nonce, audience, credentials })` checks an OpenID4VP `vp_token` and returns entries for `principal.assurance.verified`, never a principal. Build `trust` once with `credentialTrust({ issuers })`, use each `nonce` once, and let `schema` require every claim you need, because a wallet may withhold one. Map a verified claim to a role in the policy's `subject` function ([OpenID4VP](https://permdock.com/docs/standards/openid4vp)).
- A Supabase OAuth server token is an `oauth-client` actor. `subjectFromSupabase` drops the OpenID Connect identity scopes (`openid`, `profile`, `email`, `address`, `phone`, `offline_access`) from its delegation, so a token with only those reaches nothing. Let a client act for users with a policy `delegations` entry whose `to` is `{ kind: 'oauth-client', client: '<name>' }`, and map the verified id to that name with `subjectFromSupabase(claims, { clients: { <name>: env.CLIENT_ID } })` (or a function for dynamically registered clients); a literal `{ kind, id }` also works but ties the policy to one environment, never by reading identity scopes as permissions ([Supabase provider](https://permdock.com/docs/adapters/supabase#oauth-server-tokens)).

## API keys and service accounts

```ts
import { decideCredential } from "permdock";
import { generateApiKey, hashApiKey } from "permdock/server";

const decision = await decideCredential(
  permdock,
  {
    kind: "service", // or 'user'
    id: "svc_01J8",
    tenant: "o_1",
    roles: ["developer"],
    permissions: [permissions.repo.read],
    expiresAt: Temporal.Now.instant()
      .add({ hours: 30 * 24 })
      .toString(), // RFC 3339
  },
  { settings },
);
if (decision.outcome === "granted") {
  const key = generateApiKey(decision.credential.id);
  await db
    .insert(apiKeys)
    .values({
      id: decision.credential.id,
      hash: await hashApiKey(key),
      credential: decision.credential,
    });
  return key; // shown once
}
```

- Guard the endpoint that creates keys with its own permission (`apiKey.create`).
- Every key lists at least one permission, with no upper bound. A `user` key is its owner's live rights narrowed to the key, and with `tenant` to the owner's memberships inside that tenant and no global role (never put a tenant id in `ids`, which holds resource ids); a `service` key is a `kind: 'service'` principal whose tenant, roles and permissions must be within the creator's `assignableRoles` / `assignablePermissions` (otherwise `exceeds-creator`). A key cannot mint keys.
- Build the key form with `credentialPermissions(permdock, [{ preset: "read" }, { pattern: "invoice.*" }], { tenant, kind })`. It answers `{ permissions, refused }`: pass `permissions` to `decideCredential`, and show each `refused` entry with its `cause` (`interactive-only`, `global`, `not-held`). Picks are `{ preset: 'read' | 'write' }`, `{ role }`, `{ pattern }` and `{ permissions }`. It lists and never decides.
- Tenant rules come from a `SettingsSource` (`memorySettingsSource({ o_1: { credentials: { maxTtl, kinds, approval, allowNoExpiry } } })`). A key without `expiresAt` needs `allowNoExpiry`. `approval: true` makes creation `approval-required`; after approval, call `decideCredential` again with `approved: token`.
- Store only `hashApiKey(key)`. The key is `pdk_<id>_<secret><checksum>`; `parseApiKey` rejects a bad checksum before any lookup.
- A feed is `kind: 'feed'` with `on: { resource, id }`, `roles` and `permissions`. `generateFeedKey` returns `pdfeed_<id>_<secret><checksum>`, all lowercase. `expiresAt` is optional. `subjectFromApiKey(key, { kinds: ['feed'] })` accepts feed keys only. A feed cannot approve or create a key. See [feeds](https://permdock.com/docs/concepts/credentials#feeds).

Resolve keys on each request:

```ts
import { apiKeyVerifier, subjectFromApiKey } from "permdock/server";

const keys = {
  verifier: apiKeyVerifier({ find: (id) => findKeyRow(id) }), // returns { credential, hash }
  permissions,
  principals, // a PrincipalSource: the live owner of a user key
  revoked: (id) => isRevoked(id),
  settings,
  sink,
};

const subject = await subjectFromApiKey(bearer, { ...keys, tenant });
```

Never pass a `memberships` source to `createPermDock` for a service-key subject: its one membership comes from the credential. `memoryCredentialStore()` is an in-process store for tests.

When the backend then queries Postgres for the key, put the key's permission keys (and, for a service key, its tenant and roles) in an `api_key` claim and set `rls.apiKeys` in `permdock.config.ts`: the generated helpers cap every allow at the key's permissions and hold a key that names a tenant to that tenant, so RLS agrees with `can()`. The key itself never goes to the database.

When the keys live in better-supabase's `api_keys` table, use `apiKeyVerifier({ keys, manifest, allPermissions })` from `permdock/better-supabase` instead, and create the keys with `createApiKeys({ transport, prefix: "pdk" })`: PermDock parses only its own prefix. A third-party token that better-supabase's `CredentialProvider` hands out goes through `credentialGuard(provider, { permdock, use, revoke? })` from the same entry, so PermDock decides each use.

## Consent and connected clients

```ts
import { describeConsent, memoryConnectedClientSource } from "permdock";

const consent = describeConsent(permdock, delegation, { operations });
// consent.groups[].entries[]: { permission, title, description?, readOnly, destructive, ids?, operations }
// consent.unknown: scopes and types that reach no permission

const clients = memoryConnectedClientSource({ revocations }); // tests; back it with the authorization server's grants
await clients.clientsFor({ principal: user.id });
await clients.revoke({ principal: user.id, client: "cli_1" });
```

- Render a consent screen from `describeConsent`, never from the raw scope strings. Refuse or flag a request whose `unknown` is not empty.
- `describeConsent` describes the request, not what the user holds: every call is still decided.
- A `ConnectedClientSource` has `clientsFor({ principal, tenant? })` and `revoke({ principal, client, tenant? })`. `revoke` must end the grant in the authorization server and publish to the `RevocationFeed` passed as `revocations`, so open streams end. Always take `principal` from the session, never from the request body.
- Run `testConnectedClientSource(source, { principal, client, revocations })` from `permdock/testing` on your own source ([credentials](https://permdock.com/docs/concepts/credentials#connected-clients)).

## Share links

```ts
import { signCapability } from "permdock";
import { subjectFromCapability } from "permdock/jwt";

// Declare the link's roles on the resource
role("guest", [allow(permissions.quote.read, { where: { status: "sent" } })], {
  on: permissions.quote,
});

// Mint, behind a guard of its own (quote.share)
const token = await signCapability(
  {
    id: linkId,
    on: { resource: permissions.quote, id: quote.id },
    roles: ["guest"],
    expiresAt,
  },
  signer,
  { audience },
);

// Resolve
const subject = await subjectFromCapability(token, {
  jwks,
  issuer,
  audience,
  revoked,
  replay,
  viewer,
  linkPolicy,
});
```

- The result is a `kind: 'link'` principal with one `{ on, roles, via: 'link' }` membership. It never holds a scope or global role.
- `linkPolicy` returns the tenant's `LinkPolicy` (`maxLifetime`, `redeemers`, `once`). Passing the same policy to `signCapability` refuses to mint a link the resolver would refuse.
- Never an unguessable id without expiry, and never a security-definer RPC that reads the guest page's rows.
- The one exception is resolving a stored link. When links live in better-supabase's share-links block, its `resolve_share_link` is `security definer` and reads only the link table. `subjectFromShareLink(token, { shareLinks, links, ttl })` from `permdock/better-supabase` turns the row into the same link subject. The page's rows are then read through `exchangeCapability` and RLS, as for a signed link. `links` maps each subject type (the row's `subject.type`) to a resource and maps the row's role to PermDock roles. An unmapped type or role, and a revoked or expired row, are anonymous. A link pinned to a version is refused, because a capability reads the current rows; read it through better-supabase's `versions.getShared(token)`. See [row-backed links](https://permdock.com/docs/concepts/capabilities#row-backed-links).

With Supabase, let RLS serve the link through an exchange, never the link token itself:

```ts
import { exchangeCapability } from "permdock/supabase";

const accessToken = await exchangeCapability(subject, {
  key: signingJwk,
  alg: "ES256",
  kid: "permdock-links",
  ttl: 300,
});
```

`accessToken` is `role: 'anon'` with a `capability` claim and no `sub`, or `undefined` for anything but a live link. Generate the matching policies with `rls.capabilities: true` and `permdock generate --only rls`.
