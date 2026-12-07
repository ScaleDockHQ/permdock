"use client";

import type { Permission } from "permdock";
import type { ReactNode } from "react";

import { useGate } from "permdock/react";

import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

type RedactedBlockProps = {
  /** The permission the content needs, such as `report.read`. */
  readonly permission: Permission;
  /** The row the content shows; omit for a collection permission. */
  readonly data?: unknown;
  /** Rendered only when the permission is granted. */
  readonly children: ReactNode;
  /**
   * Stand-in content drawn blurred in place of `children`, such as a sample
   * chart. Never pass the real content: it would be in the page.
   */
  readonly placeholder?: ReactNode;
  /** Called with the plans that would show the content. */
  readonly onUpgrade?: (plans: readonly string[]) => void;
  readonly className?: string;
};

/**
 * Content for users who may see it; for everyone else a blurred stand-in with
 * the reason on top, and an upgrade button when a plan would grant it. The
 * content is not rendered at all when it is hidden, so it never reaches the
 * page. Keep the server from loading it too: check the same permission there.
 */
export function RedactedBlock({
  permission,
  data,
  children,
  placeholder,
  onUpgrade,
  className,
}: RedactedBlockProps) {
  const gate = useGate(permission, data);
  if (gate.allowed) {
    return children;
  }
  return (
    <div className={cn("relative overflow-hidden rounded-lg", className)}>
      <div aria-hidden className="pointer-events-none blur-sm select-none">
        {placeholder ?? (
          <div className="flex flex-col gap-2 p-4">
            <Skeleton className="h-4 w-3/4 animate-none" />
            <Skeleton className="h-4 w-1/2 animate-none" />
            <Skeleton className="h-24 w-full animate-none" />
          </div>
        )}
      </div>
      {gate.pending ? null : (
        <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 bg-background/60 p-4 text-center">
          <p className="text-sm font-medium">{gate.reason.title}</p>
          <p className="text-xs text-muted-foreground">{gate.reason.detail}</p>
          {onUpgrade !== undefined && gate.upgrade.length > 0 ? (
            <Button size="sm" onClick={() => onUpgrade(gate.upgrade)}>
              Upgrade to {gate.upgrade.join(" or ")}
            </Button>
          ) : null}
        </div>
      )}
    </div>
  );
}
