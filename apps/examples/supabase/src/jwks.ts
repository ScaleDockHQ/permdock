/** A JSON Web Key Set (RFC 7517), as `/auth/v1/.well-known/jwks.json` serves it. */
export type JsonWebKeySet = { keys: JsonWebKey[] };

/**
 * The project's signing keys, for `@supabase/server` to verify tokens without a
 * round trip per request.
 */
export async function fetchJwks(url: string): Promise<JsonWebKeySet> {
  const response = await fetch(new URL("/auth/v1/.well-known/jwks.json", url));
  if (!response.ok) {
    throw new Error(`JWKS request failed: ${String(response.status)}`);
  }
  const body: unknown = await response.json();
  if (
    typeof body !== "object" ||
    body === null ||
    !("keys" in body) ||
    !Array.isArray(body.keys)
  ) {
    throw new Error("JWKS response has no keys");
  }
  // SAFETY: the Auth server returns an RFC 7517 key set; the check above confirms the keys array.
  return body as JsonWebKeySet;
}
