import type { AccessSummary as Summary, Permission, Role } from "permdock";
import type { ReactNode } from "react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";

type AccessSummaryProps = {
  /**
   * What accessSummary answered on the server for one member; `undefined` while
   * it loads.
   */
  readonly summary: Summary | undefined;
  /** Why the summary could not be loaded; shown in place of it. */
  readonly error?: string;
  /** The control that loads the summary again, shown under `error`. */
  readonly retry?: ReactNode;
  /** The control that assigns a role, shown when the member holds none. */
  readonly assign?: ReactNode;
};

function titleOf(leaf: Role | Permission): string {
  return typeof leaf.meta.title === "string" ? leaf.meta.title : leaf.key;
}

/**
 * The roles and permissions one member holds in the active tenant, with their
 * name and last use when the sources answer them. It has no hooks, so it also
 * renders in a Server Component; `retry` and `assign` are slots for your own
 * controls. accessSummary lists and gates nothing: check your own permission
 * before you load the summary.
 */
export function AccessSummary({
  summary,
  error,
  retry,
  assign,
}: AccessSummaryProps) {
  if (error !== undefined) {
    return (
      <Alert variant="destructive">
        <AlertTitle>The access summary did not load</AlertTitle>
        <AlertDescription>
          {error}
          {retry}
        </AlertDescription>
      </Alert>
    );
  }
  if (summary === undefined) {
    return (
      <div aria-busy className="grid gap-4">
        <Skeleton className="h-4 w-40" />
        <div className="flex gap-2">
          <Skeleton className="h-5 w-16" />
          <Skeleton className="h-5 w-20" />
        </div>
        <div className="grid gap-1">
          <Skeleton className="h-4 w-48" />
          <Skeleton className="h-4 w-36" />
          <Skeleton className="h-4 w-44" />
        </div>
      </div>
    );
  }
  return (
    <section className="grid gap-4">
      <div className="grid gap-1">
        <div className="flex items-center gap-2">
          <h3 className="text-sm font-medium">
            {summary.display?.name ?? summary.principal}
          </h3>
          {summary.suspended ? (
            <Badge variant="destructive">Suspended</Badge>
          ) : null}
        </div>
        {summary.lastUsedAt === undefined ? null : (
          <p className="text-xs text-muted-foreground">
            Last used on{" "}
            <time dateTime={summary.lastUsedAt}>
              {summary.lastUsedAt.slice(0, 10)}
            </time>
          </p>
        )}
      </div>
      <div className="grid gap-2">
        <h4 className="text-sm font-medium">Roles</h4>
        {summary.roles.length === 0 ? (
          <div className="grid justify-items-start gap-2">
            <p className="text-sm text-muted-foreground">No roles</p>
            {assign}
          </div>
        ) : (
          <ul className="flex flex-wrap gap-2">
            {summary.roles.map((role) => (
              <li key={role.key}>
                <Badge variant="secondary">{titleOf(role)}</Badge>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="grid gap-2">
        <h4 className="text-sm font-medium">Permissions</h4>
        {summary.permissions.length === 0 ? (
          <p className="text-sm text-muted-foreground">No permissions</p>
        ) : (
          <ul className="grid gap-1 text-sm">
            {summary.permissions.map((permission) => (
              <li key={permission.key}>{titleOf(permission)}</li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
