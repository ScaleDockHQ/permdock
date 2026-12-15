import type {
  WebBotAuthJwk,
  WebBotAuthKeys,
  WebBotAuthResolvedKey,
} from "./web-bot-auth.ts";

import { cacheControlMaxAge, clampTtl } from "../core/cache-control.ts";
import { bytesToBase64Url, sha256 } from "../core/sha256.ts";
import { nowSeconds } from "../core/time.ts";
import { timeoutSignal } from "../core/timeout.ts";

/**
 * Milliseconds a key directory fetch may take before the signature counts as
 * unverifiable.
 */
const DIRECTORY_TIMEOUT_MS = 5000;

const DIRECTORY_PATH = "/.well-known/http-message-signatures-directory";

/** Seconds a directory is reused: its `max-age`, within these bounds. */
const DEFAULT_TTL = 3600;
const MIN_TTL = 60;
const MAX_TTL = 86_400;
const MAX_DIRECTORIES = 100;

/** Seconds before a key the cached directory lacks fetches it again. */
const MISS_COOLDOWN = 60;

export type DiscoverViaSignatureAgentOptions = {
  readonly allow: readonly string[];
  readonly fetch?: typeof fetch;
};

type Directory = {
  /** By RFC 7638 thumbprint, which is what `keyid` must be. */
  readonly keys: ReadonlyMap<string, WebBotAuthJwk>;
  readonly fetchedAt: number;
  readonly expiresAt: number;
};

type Location = { readonly fetchUrl: string; readonly identifier: string };

/** The members RFC 7638 (and RFC 8037 for OKP) hashes, in order. */
const THUMBPRINT_MEMBERS: ReadonlyMap<string, readonly string[]> = new Map([
  ["EC", ["crv", "kty", "x", "y"]],
  ["OKP", ["crv", "kty", "x"]],
  ["RSA", ["e", "kty", "n"]],
]);

function thumbprintOf(key: WebBotAuthJwk): string | undefined {
  const members = THUMBPRINT_MEMBERS.get(key.kty ?? "");
  if (members?.every((name) => typeof key[name] === "string") !== true) {
    return undefined;
  }
  return bytesToBase64Url(
    sha256(
      JSON.stringify(
        Object.fromEntries(members.map((name) => [name, key[name]])),
      ),
    ),
  );
}

/**
 * What a `Signature-Agent` member resolves to
 * (draft-ietf-webbotauth-httpsig-protocol-00 section 5.5): the URL to fetch,
 * and the identifier, which leaves the query out. An unsupported type, or a
 * `directory` value that is not an origin, resolves to nothing.
 */
function locate(
  agent: string,
  type: string,
  allow: ReadonlySet<string>,
): Location | undefined {
  const url = URL.parse(agent);
  if (
    url?.protocol !== "https:" ||
    url.username !== "" ||
    url.password !== "" ||
    !allow.has(url.hostname)
  ) {
    return undefined;
  }
  if (type === "jwks_uri") {
    url.hash = "";
    return { fetchUrl: url.href, identifier: `${url.origin}${url.pathname}` };
  }
  if (type !== "directory" || url.href !== `${url.origin}/`) {
    return undefined;
  }
  const directory = `${url.origin}${DIRECTORY_PATH}`;
  return { fetchUrl: directory, identifier: directory };
}

function isWebBotAuthJwk(value: unknown): value is WebBotAuthJwk {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Only a 200 counts, and a redirect is never followed (section 5.5). */
async function loadDirectory(
  fetchFn: typeof fetch,
  url: string,
): Promise<Directory | undefined> {
  try {
    const response = await fetchFn(url, {
      headers: {
        accept:
          "application/http-message-signatures-directory+json, application/jwk-set+json, application/json",
      },
      redirect: "manual",
      signal: timeoutSignal(DIRECTORY_TIMEOUT_MS),
    });
    if (response.status !== 200) {
      return undefined;
    }
    const body: unknown = await response.json();
    const keys: unknown =
      body !== null && typeof body === "object"
        ? Reflect.get(body, "keys")
        : undefined;
    if (!Array.isArray(keys)) {
      return undefined;
    }
    const now = nowSeconds();
    const ttl =
      cacheControlMaxAge(response.headers.get("cache-control")) ?? DEFAULT_TTL;
    return {
      keys: new Map(
        keys.filter(isWebBotAuthJwk).flatMap((key) => {
          const thumbprint = thumbprintOf(key);
          return thumbprint === undefined ? [] : [[thumbprint, key] as const];
        }),
      ),
      fetchedAt: now,
      expiresAt: now + clampTtl(ttl, MIN_TTL, MAX_TTL),
    };
  } catch {
    return undefined;
  }
}

/**
 * Finds a signer's key through its `Signature-Agent` member, on the hosts in
 * `allow`: the well-known directory of an origin, or the JWK Set a member with
 * `type=jwks_uri` names. `keyid` is compared with each key's thumbprint. A
 * fetched directory is reused for its `max-age` (one hour without one, between
 * a minute and a day), and a newer one that lacks a key replaces it; a failed
 * fetch finds no key and replaces nothing.
 */
export function discoverViaSignatureAgent(
  options: DiscoverViaSignatureAgentOptions,
): WebBotAuthKeys {
  const fetchFn = options.fetch ?? fetch;
  const allow = new Set(options.allow);
  const directories = new Map<string, Directory>();
  const inFlight = new Map<string, Promise<Directory | undefined>>();

  async function refresh(url: string): Promise<Directory | undefined> {
    const directory = await loadDirectory(fetchFn, url);
    if (directory !== undefined) {
      directories.delete(url);
      directories.set(url, directory);
      const [oldest] = directories.keys();
      if (directories.size > MAX_DIRECTORIES && oldest !== undefined) {
        directories.delete(oldest);
      }
    }
    return directory;
  }

  function load(url: string): Promise<Directory | undefined> {
    const pending =
      inFlight.get(url) ??
      refresh(url).finally(() => {
        inFlight.delete(url);
      });
    inFlight.set(url, pending);
    return pending;
  }

  return {
    lookup: async ({
      keyid,
      agent,
      agentType,
    }): Promise<WebBotAuthResolvedKey | undefined> => {
      const location =
        agent === undefined
          ? undefined
          : locate(agent, agentType ?? "directory", allow);
      if (location === undefined) {
        return undefined;
      }
      const now = nowSeconds();
      const cached = directories.get(location.fetchUrl);
      const fresh =
        cached !== undefined &&
        cached.expiresAt > now &&
        (cached.keys.has(keyid) || cached.fetchedAt + MISS_COOLDOWN > now);
      const directory = fresh ? cached : await load(location.fetchUrl);
      const key = directory?.keys.get(keyid);
      return key === undefined
        ? undefined
        : { key, agent: location.identifier };
    },
  };
}
