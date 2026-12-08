import type { AccessSummary as Summary, Permission, Role } from "permdock";

import { Badge } from "@/components/ui/badge";

type AccessSummaryProps = {
  /** What accessSummary answered on the server for one member. */
  readonly summary: Summary;
};

function titleOf(leaf: Role | Permission): string {
  return typeof leaf.meta.title === "string" ? leaf.meta.title : leaf.key;
}

/**
 * The roles and permissions one member holds in the active tenant, with their
 * name and last use when the sources answer them. It has no hooks, so it also
 * renders in a Server Component. accessSummary lists and gates nothing: check
 * your own permission before you load the summary.
 */
export function AccessSummary({ summary }: AccessSummaryProps) {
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
          <p className="text-sm text-muted-foreground">No roles</p>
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
