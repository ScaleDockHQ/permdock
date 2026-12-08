import type { AppData } from "../core/app-data.ts";
import type { ClaimsMap } from "../core/claims-map.ts";
import type { DecisionSink, TokenVerifier } from "../core/interfaces.ts";
import type { RevocationFeed } from "../core/revocations.ts";

export const SCIM_CONTENT_TYPE = "application/scim+json";
export const USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
export const GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
export const LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
export const ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error";
export const PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/** The RFC 7643 section 3.3 Group extension that carries PermDock roles. */
export const ROLES_EXTENSION =
  "urn:ietf:params:scim:schemas:extension:permdock:2.0:Group";
/**
 * The extension that carries the application's own data (`x`) on a User or a
 * Group.
 */
export const APP_DATA_EXTENSION =
  "urn:ietf:params:scim:schemas:extension:permdock:2.0:AppData";

export type DirectoryMeta = {
  readonly created: string;
  readonly lastModified: string;
  readonly location?: string;
  readonly resourceType?: "User" | "Group";
};

export type DirectoryEmail = {
  readonly value: string;
  readonly primary?: boolean;
  readonly type?: string;
};

export type DirectoryUser = {
  readonly id: string;
  readonly externalId?: string;
  readonly userName: string;
  readonly active: boolean;
  readonly emails?: readonly DirectoryEmail[];
  /**
   * The application's own data, from the `AppData` extension; plain JSON, never
   * read by a decision.
   */
  readonly x?: AppData;
  readonly meta: DirectoryMeta;
};

export type DirectoryGroupMember = { readonly value: string };

export type DirectoryGroup = {
  readonly id: string;
  readonly externalId?: string;
  readonly displayName: string;
  readonly members: readonly DirectoryGroupMember[];
  readonly roles?: readonly string[];
  /**
   * The application's own data, from the `AppData` extension; plain JSON, never
   * read by a decision.
   */
  readonly x?: AppData;
  readonly meta: DirectoryMeta;
};

export type ScimCompareOp = "eq" | "ne" | "co" | "sw";

export type ScimFilter =
  | {
      readonly op: ScimCompareOp;
      readonly attribute: string;
      readonly value: string | boolean;
    }
  | { readonly op: "pr"; readonly attribute: string }
  | { readonly op: "and" | "or"; readonly filters: readonly ScimFilter[] };

export type ScimPage = {
  readonly startIndex?: number;
  readonly count?: number;
  readonly cursor?: string;
};

export type ScimPageResult<T> = {
  readonly Resources: readonly T[];
  readonly totalResults: number;
  readonly startIndex?: number;
  readonly itemsPerPage?: number;
  readonly nextCursor?: string;
};

export type ScimPatchOp = {
  readonly op: "add" | "replace" | "remove";
  readonly path?: string;
  readonly value?: unknown;
};

export type DirectoryStore = {
  /** Shown in errors and events; optional, as on every extension interface. */
  readonly name?: string;
  getUser: (
    tenant: string,
    id: string,
  ) => DirectoryUser | null | Promise<DirectoryUser | null>;
  findUsers: (
    tenant: string,
    filter: ScimFilter | undefined,
    page: ScimPage,
  ) => ScimPageResult<DirectoryUser> | Promise<ScimPageResult<DirectoryUser>>;
  putUser: (
    tenant: string,
    user: DirectoryUser,
  ) => DirectoryUser | Promise<DirectoryUser>;
  patchUser: (
    tenant: string,
    id: string,
    ops: readonly ScimPatchOp[],
  ) => DirectoryUser | Promise<DirectoryUser>;
  deleteUser: (tenant: string, id: string) => void | Promise<void>;
  getGroup: (
    tenant: string,
    id: string,
  ) => DirectoryGroup | null | Promise<DirectoryGroup | null>;
  findGroups: (
    tenant: string,
    filter: ScimFilter | undefined,
    page: ScimPage,
  ) => ScimPageResult<DirectoryGroup> | Promise<ScimPageResult<DirectoryGroup>>;
  putGroup: (
    tenant: string,
    group: DirectoryGroup,
  ) => DirectoryGroup | Promise<DirectoryGroup>;
  patchGroup: (
    tenant: string,
    id: string,
    ops: readonly ScimPatchOp[],
  ) => DirectoryGroup | Promise<DirectoryGroup>;
  deleteGroup: (tenant: string, id: string) => void | Promise<void>;
  groupsFor: (
    tenant: string,
    userId: string,
  ) => readonly DirectoryGroup[] | Promise<readonly DirectoryGroup[]>;
};

export type ScimTokenOptions = {
  readonly hash: "sha256";
  readonly lookup: (
    tenant: string,
  ) => string | undefined | Promise<string | undefined>;
};

export type DirectoryChange = {
  readonly tenant: string;
  readonly userIds: readonly string[];
  /**
   * `session-revoked` when a user was deactivated or deleted; `changed`
   * otherwise.
   */
  readonly kind: "session-revoked" | "changed";
};

export type ScimHandlerOptions = {
  readonly directory: DirectoryStore;
  readonly tenant: string | ((request: Request) => string | Promise<string>);
  readonly token?: ScimTokenOptions;
  readonly verifier?: TokenVerifier;
  readonly audience?: string;
  /**
   * With `verifier`: where the JWT names its tenant (`claims.tenant`); default
   * `tenant`, then `tid`.
   */
  readonly claims?: Pick<ClaimsMap, "tenant">;
  readonly groupRoles?: Readonly<Record<string, readonly string[]>>;
  readonly assignable?: readonly string[];
  readonly sink?: DecisionSink;
  readonly onChange?: (change: DirectoryChange) => void | Promise<void>;
  /**
   * Publishes for each affected user's id, `externalId` and `userName`:
   * `session-revoked` when a user is deactivated (`active: false`) or deleted,
   * so open connections end; `changed` otherwise, so they revalidate.
   */
  readonly revocations?: RevocationFeed;
  readonly onUnknownRole?: (name: string) => void;
};

export type DirectoryMembershipMatch = "externalId" | "userName" | "either";

export type DirectoryMembershipSourceOptions = {
  readonly match?: DirectoryMembershipMatch;
  readonly groupRoles?: Readonly<Record<string, readonly string[]>>;
  readonly assignable?: readonly string[];
  readonly onUnknownRole?: (name: string) => void;
  /**
   * Also reads the groups that hold the user's groups as members, level by
   * level: `true` reads 8 levels above the user's own groups, `{ depth }` that
   * many, at most 32. A group counts once, so a cycle ends the walk. A group
   * past the bound grants nothing, and a `depth` that is not a whole number
   * above zero reads the user's own groups only. `groupsFor` is then called
   * with a group id.
   */
  readonly nestedGroups?: true | { readonly depth: number };
};

export class DirectoryUniquenessError extends Error {
  public override readonly name = "DirectoryUniquenessError";
  public readonly code = "uniqueness" as const;

  public constructor(message = "uniqueness") {
    super(message);
  }
}

export class DirectoryNotFoundError extends Error {
  public override readonly name = "DirectoryNotFoundError";
  public readonly code = "not-found" as const;

  public constructor(message = "not found") {
    super(message);
  }
}

function isNamedError(error: unknown, name: string, code: string): boolean {
  return (
    error instanceof Error &&
    error.name === name &&
    Reflect.get(error, "code") === code
  );
}

/**
 * Matches by `name` and `code`, so an error from another copy of the module
 * still maps.
 */
export function isDirectoryUniquenessError(
  error: unknown,
): error is DirectoryUniquenessError {
  return isNamedError(error, "DirectoryUniquenessError", "uniqueness");
}

/**
 * Matches by `name` and `code`, so an error from another copy of the module
 * still maps.
 */
export function isDirectoryNotFoundError(
  error: unknown,
): error is DirectoryNotFoundError {
  return isNamedError(error, "DirectoryNotFoundError", "not-found");
}
