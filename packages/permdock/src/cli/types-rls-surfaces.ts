/** A permission reference from the app's definitions; only its `key` is read. */
export type RlsPermissionRef = { readonly key: string };

/**
 * One private Realtime topic pattern, such as `org:{organization}:chat`:
 * `:`-separated segments, one of them `{<scope>}`, which holds the id of a
 * scope instance.
 */
export type RlsRealtimeTopic = {
  /** Receive broadcast and presence messages: `select` on `realtime.messages`. */
  readonly read: RlsPermissionRef;
  /** Send broadcast messages and track presence: `insert`. Absent: nobody may. */
  readonly write?: RlsPermissionRef;
  /**
   * Opt-in persisted broadcast replay (`insert` on `realtime.messages` for
   * `extension = 'broadcast'`, distinct from live broadcast writes). Absent: no
   * persistence policy is emitted.
   */
  readonly persist?: RlsPermissionRef;
};

export type RlsRealtime = {
  readonly topics: Readonly<Record<string, RlsRealtimeTopic>>;
};

/** One Storage bucket whose object paths start with a scope instance id. */
export type RlsStorageBucket = {
  readonly scope: string;
  /**
   * The 1-based folder of the object name that holds the id, the entry
   * `storage.foldername(name)` would return. Default 1.
   */
  readonly folder?: number;
  /** Download and list: `select` on `storage.objects`. */
  readonly read?: RlsPermissionRef;
  /** Upload and overwrite: `insert` and `update`. */
  readonly write?: RlsPermissionRef;
  readonly delete?: RlsPermissionRef;
};

export type RlsStorage = {
  readonly buckets: Readonly<Record<string, RlsStorageBucket>>;
};

/**
 * `rls.readAudit`: who reads `permdock_read_audit` and how long its rows stay.
 * It applies when a resource declares `audit: { reads: 'logged' }`.
 */
export type RlsReadAudit = {
  /**
   * The permission key whose holders in a tenant read that tenant's audit rows;
   * without scopes, whose holders read every row. Unset: no client role reads
   * the audit.
   */
  readonly review?: string;
  /**
   * How long a row stays, as `'<n> days'` (or `minutes`, `hours`, `months`,
   * `years`). Writes `permdock_read_audit_prune()`, which a `pg_cron` job
   * calls.
   */
  readonly retain?: string;
};
