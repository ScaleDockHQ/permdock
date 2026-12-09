/**
 * The conformance vectors for approval covers and manager walks: leave
 * requests, expense claims and timesheets decided through a chain of staff rows
 * where rows have no account, covers are limited to a permission or have ended,
 * and a requester covers their own manager.
 *
 * To add a case, add a row to `STAFF`, `REQUESTS` or `COVERS` and a vector to
 * `DECIDES`: each vector names the request and every user who decides it, and
 * the test asserts that no one else does. CentraKit's own fixtures fit the same
 * shape.
 */

export const O1 = "90000000-0000-4000-8000-000000000001";

const id = (prefix: number, n: number): string =>
  `${String(prefix)}0000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
export const user = (n: number): string => id(0, n);
export const row = (n: number): string => id(1, n);
export const request = (n: number): string => id(2, n);

/** Every user the vectors know, by name. */
export const USERS = {
  ANNA: user(1),
  BEN: user(2),
  CLEO: user(3),
  EMP: user(4),
  SELF: user(5),
  EXPENSE_COVER: user(6),
  ALL_COVER: user(7),
  ENDED_COVER: user(8),
  LEAVE_COVER: user(9),
  TIME_COVER: user(10),
  TOP: user(11),
  U20: user(12),
  U21: user(13),
  LEAF: user(14),
} as const;
export type UserName = keyof typeof USERS;
// SAFETY: the keys of USERS are exactly the UserName union.
export const USER_NAMES = Object.keys(USERS) as readonly UserName[];

/**
 * Staff rows, `[row, user, reportsTo, status]`. Rows 2 and 4 have no account.
 *
 * row 1 Anna <- row 2 (no account) <- row 3 Ben <- row 4 (no account) <- row 6
 * Emp ^- row 5 Cleo, row 7 Self
 *
 * The long chart is rows 100 to 124: Top at 100, U21 at 103, U20 at 104 and
 * Leaf at 124, and no account on the rows between. Leaf's row is 24 steps below
 * Top, 21 below U21 and 20 below U20.
 */
export const STAFF: readonly (readonly [
  number,
  UserName | null,
  number | null,
  string,
])[] = [
  [1, "ANNA", null, "active"],
  [2, null, 1, "active"],
  [3, "BEN", 2, "active"],
  [4, null, 3, "active"],
  [5, "CLEO", 3, "active"],
  [6, "EMP", 4, "active"],
  [7, "SELF", 3, "active"],
  ...Array.from(
    { length: 25 },
    (_, n): [number, UserName | null, number | null, string] => [
      100 + n,
      n === 0
        ? "TOP"
        : n === 3
          ? "U21"
          : n === 4
            ? "U20"
            : n === 24
              ? "LEAF"
              : null,
      n === 0 ? null : 100 + n - 1,
      "active",
    ],
  ),
];

/** Requests, `[table, request, staff row]`. */
export const REQUESTS: readonly (readonly [
  "leave_requests" | "expense_claims" | "timesheets",
  number,
  number,
])[] = [
  ["leave_requests", 1, 6],
  ["leave_requests", 2, 7],
  ["leave_requests", 3, 5],
  ["expense_claims", 1, 6],
  ["expense_claims", 2, 7],
  ["timesheets", 1, 6],
  ["timesheets", 2, 124],
];

/**
 * Covers, `[delegator, delegate, permissions, ended]`. A cover with
 * `permissions` counts only for those; an ended one counts for nobody.
 */
export const COVERS: readonly (readonly [
  UserName,
  UserName,
  readonly string[] | null,
  boolean,
])[] = [
  ["BEN", "EXPENSE_COVER", ["expense.approve"], false],
  ["BEN", "ALL_COVER", null, false],
  ["BEN", "ENDED_COVER", null, true],
  ["BEN", "LEAVE_COVER", ["timeOff.approve"], false],
  // Self takes part in the chain below Ben and also covers Ben: the requester
  // is never their own decider.
  ["BEN", "SELF", null, false],
  ["ANNA", "TIME_COVER", ["timeTracking.approve"], false],
];

export type DeciderName =
  | "leave"
  | "expense"
  | "timesheet"
  | "timesheet_deep"
  | "timesheet_unmapped";

export type DecideVector = {
  readonly name: string;
  readonly decider: DeciderName;
  readonly request: number;
  /** Every user who decides it; no one else does. */
  readonly deciders: readonly UserName[];
};

export const DECIDES: readonly DecideVector[] = [
  {
    name: "leave through two rows without an account: managers, covers for every permission and for leave",
    decider: "leave",
    request: 1,
    deciders: ["ANNA", "BEN", "ALL_COVER", "LEAVE_COVER", "SELF"],
  },
  {
    name: "a requester who covers their own manager does not decide their own leave",
    decider: "leave",
    request: 2,
    deciders: ["ANNA", "BEN", "ALL_COVER", "LEAVE_COVER"],
  },
  {
    name: "leave of a colleague under the same manager",
    decider: "leave",
    request: 3,
    deciders: ["ANNA", "BEN", "ALL_COVER", "LEAVE_COVER", "SELF"],
  },
  {
    name: "a cover limited to expense.approve decides expenses and not leave",
    decider: "expense",
    request: 1,
    deciders: ["ANNA", "BEN", "ALL_COVER", "EXPENSE_COVER", "SELF"],
  },
  {
    name: "a requester who covers their own manager does not decide their own expense",
    decider: "expense",
    request: 2,
    deciders: ["ANNA", "BEN", "ALL_COVER", "EXPENSE_COVER"],
  },
  {
    name: "a cover of the second manager up, limited to timeTracking.approve",
    decider: "timesheet",
    request: 1,
    deciders: ["ANNA", "BEN", "ALL_COVER", "TIME_COVER", "SELF"],
  },
  {
    name: "a decider with no permission counts only covers for every permission",
    decider: "timesheet_unmapped",
    request: 1,
    deciders: ["ANNA", "BEN", "ALL_COVER", "SELF"],
  },
  {
    name: "depth 20 on a chart 24 rows deep reaches 20 rows up and no further",
    decider: "timesheet",
    request: 2,
    deciders: ["U20"],
  },
  {
    name: "depth 24 reaches the top of the same chart",
    decider: "timesheet_deep",
    request: 2,
    deciders: ["U20", "U21", "TOP"],
  },
];
