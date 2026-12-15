import type { Permission } from "../core/permission-types.ts";
import type { AuthorizationDetail, Delegation } from "../core/subject.ts";

import { byCodePoint } from "../core/compare.ts";
import { freezeDeep } from "../core/freeze.ts";

/** A permission the run needs, for every row or for the one resource `id`. */
export type DelegationNeed =
  | Permission
  | { readonly permission: Permission; readonly id: string };

/** A GNAP `access` object (RFC 9635 section 8). */
export type DelegationAccess = {
  readonly type: string;
  readonly actions: readonly string[];
  readonly identifier?: string;
};

export type DelegationRequestOptions = {
  /**
   * The URI your authorization server registers resource types under, such as
   * `https://api.example.com/types`. A GNAP `type` becomes
   * `<accessTypes>/<resource>`; without it, the resource name.
   */
  readonly accessTypes?: string;
};

/** The short names of the RFC 8693 section 3 token types. */
export type TokenTypeName =
  | "access_token"
  | "refresh_token"
  | "id_token"
  | "jwt";

/** A token type: a short name, or any other token type URI. */
export type TokenType = TokenTypeName | `${string}:${string}`;

export type ExchangedToken = {
  readonly token: string;
  readonly type: TokenType;
};

export type TokenExchangeOptions = {
  /** The token of the person or service the run acts for. */
  readonly subject: ExchangedToken;
  /** The token of the agent, so the issued token names it in `act`. */
  readonly actor?: ExchangedToken;
  /** RFC 8707 resource indicators of the API the token is for. */
  readonly resource?: string | readonly string[];
  /** Logical names of the services the token is for. */
  readonly audience?: string | readonly string[];
  /** Default `access_token`. */
  readonly requestedTokenType?: TokenType;
  /**
   * The parameter that names the authority. Default `scope`, and
   * `authorization_details` as soon as a need names one resource.
   */
  readonly carrier?: "scope" | "authorization_details";
};

export type DelegationRequest = {
  /** The OAuth scopes; absent when a need names one resource. */
  readonly scopes?: readonly string[];
  /** RFC 9396 `authorization_details`. */
  readonly authorizationDetails: readonly AuthorizationDetail[];
  /** The `access` array of a GNAP grant request (RFC 9635 section 2.1). */
  readonly access: readonly DelegationAccess[];
  /** The delegation a token with the default `carrier` would carry. */
  readonly delegation: Delegation;
  /**
   * The body of an RFC 8693 token exchange. Your OAuth client authenticates and
   * sends it.
   */
  readonly tokenExchange: (options: TokenExchangeOptions) => URLSearchParams;
};

const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
const TOKEN_TYPE = "urn:ietf:params:oauth:token-type:";

function tokenTypeUri(type: TokenType): string {
  return type.includes(":") ? type : `${TOKEN_TYPE}${type}`;
}

type Entry = {
  readonly resource: string;
  readonly actions: Set<string>;
  readonly identifier?: string;
};

/**
 * Splits a need. An `id` that is missing or empty throws: without it the need
 * would cover every row.
 */
function readNeed(need: DelegationNeed): {
  readonly permission: Permission;
  readonly id?: string;
} {
  if (!("permission" in need)) {
    return { permission: need };
  }
  const id: unknown = need.id;
  if (typeof id !== "string" || id === "") {
    throw new TypeError(
      `PermDock: the need for ${need.permission.key} has no resource id; pass the permission itself to ask for every row`,
    );
  }
  return { permission: need.permission, id };
}

function assertDelegable(permission: Permission, id: string | undefined): void {
  if (permission.meta.interactiveOnly === true) {
    throw new TypeError(
      `PermDock: ${permission.key} is interactiveOnly, so no token can delegate it`,
    );
  }
  if (id !== undefined && permission.kind !== "instance") {
    throw new TypeError(
      `PermDock: ${permission.key} cannot be limited to one resource id`,
    );
  }
}

function grouped(
  needs: readonly { readonly permission: Permission; readonly id?: string }[],
): readonly Entry[] {
  const entries = new Map<string, Entry>();
  for (const { permission, id } of needs) {
    const key = JSON.stringify([permission.resource, id ?? null]);
    const entry = entries.get(key) ?? {
      resource: permission.resource,
      actions: new Set<string>(),
      ...(id === undefined ? {} : { identifier: id }),
    };
    entry.actions.add(permission.action);
    entries.set(key, entry);
  }
  return [...entries.values()];
}

function appendAll(
  body: URLSearchParams,
  name: string,
  values: string | readonly string[] | undefined,
): void {
  for (const value of typeof values === "string" ? [values] : (values ?? [])) {
    body.append(name, value);
  }
}

/**
 * The authority a run asks its authorization server for: exactly `needs`, in
 * the forms PermDock later reads from the issued token. It signs nothing, sends
 * nothing and mints nothing. Throws when `needs` is empty, because a request
 * without a scope gets the server's default, when a need has an `id` that is
 * not a non-empty string, and for a permission no token can delegate.
 */
export function delegationRequest(
  needs: readonly DelegationNeed[],
  options: DelegationRequestOptions = {},
): DelegationRequest {
  if (needs.length === 0) {
    throw new TypeError("PermDock: delegationRequest needs a permission");
  }
  const list = needs.map(readNeed);
  for (const need of list) {
    assertDelegable(need.permission, need.id);
  }
  const entries = grouped(list);
  const pinned = entries.some((entry) => entry.identifier !== undefined);
  const base = options.accessTypes?.replace(/\/$/u, "");
  const authorized = (type: (resource: string) => string): DelegationAccess[] =>
    entries.map((entry) => ({
      type: type(entry.resource),
      actions: [...entry.actions].toSorted(byCodePoint),
      ...(entry.identifier === undefined
        ? {}
        : { identifier: entry.identifier }),
    }));
  const authorizationDetails = authorized((resource) => resource);
  const access = authorized((resource) =>
    base === undefined ? resource : `${base}/${resource}`,
  );
  // A scope covers every row, so it would widen a need for one resource.
  const scopes = pinned
    ? undefined
    : [...new Set(list.map((need) => need.permission.scope))].toSorted(
        byCodePoint,
      );
  const tokenExchange = (exchange: TokenExchangeOptions): URLSearchParams => {
    const carrier =
      exchange.carrier ??
      (scopes === undefined ? "authorization_details" : "scope");
    const body = new URLSearchParams({ grant_type: GRANT_TYPE });
    appendAll(body, "resource", exchange.resource);
    appendAll(body, "audience", exchange.audience);
    if (carrier === "authorization_details") {
      body.set("authorization_details", JSON.stringify(authorizationDetails));
    } else if (scopes === undefined) {
      throw new TypeError(
        "PermDock: a scope cannot limit a token to one resource; use authorization_details",
      );
    } else {
      body.set("scope", scopes.join(" "));
    }
    body.set(
      "requested_token_type",
      tokenTypeUri(exchange.requestedTokenType ?? "access_token"),
    );
    body.set("subject_token", exchange.subject.token);
    body.set("subject_token_type", tokenTypeUri(exchange.subject.type));
    if (exchange.actor !== undefined) {
      body.set("actor_token", exchange.actor.token);
      body.set("actor_token_type", tokenTypeUri(exchange.actor.type));
    }
    return body;
  };
  return Object.freeze({
    ...freezeDeep({
      ...(scopes === undefined ? {} : { scopes }),
      authorizationDetails,
      access,
      delegation: scopes === undefined ? { authorizationDetails } : { scopes },
    }),
    tokenExchange,
  });
}
