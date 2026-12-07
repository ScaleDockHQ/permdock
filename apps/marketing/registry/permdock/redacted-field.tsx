"use client";

import type { Permission } from "permdock";
import type { ReactNode } from "react";

import { useRedaction } from "permdock/react";

import { cn } from "@/lib/utils";

type RedactedFieldProps<R extends object> = {
  /** The read permission whose grants list the fields, such as `invoice.read`. */
  readonly permission: Permission<string, unknown, "instance">;
  /** The row as the server sent it, after `pick`. */
  readonly row: R;
  readonly field: keyof R & string;
  /** How to show the value; the field's text by default. */
  readonly children?: ReactNode;
  /** What stands in for a hidden value. It never holds the value itself. */
  readonly placeholder?: string;
  readonly className?: string;
};

/**
 * One field of a row, or a blurred placeholder with the reason when the
 * signed-in user may not see it. Run the row through `pick` on the server
 * first: this decides what to show, and a value the server sent stays in the
 * page source whatever it renders.
 */
export function RedactedField<R extends object>({
  permission,
  row,
  field,
  children,
  placeholder = "••••••",
  className,
}: RedactedFieldProps<R>) {
  const view = useRedaction(permission, row).field(field);
  if (view.visible) {
    return (
      <span className={className}>{children ?? String(row[field] ?? "")}</span>
    );
  }
  const reason = view.pending ? undefined : view.reason.detail;
  return (
    <span className={cn("inline-flex items-center", className)} title={reason}>
      <span
        aria-hidden
        className={cn(
          "rounded-sm bg-muted px-1 text-muted-foreground blur-[3px] select-none",
          view.pending && "animate-pulse",
        )}
      >
        {placeholder}
      </span>
      <span className="sr-only">{reason ?? "Loading"}</span>
    </span>
  );
}
