"use client";

import type { ConnectedClient } from "permdock";
import type { ActionResult } from "permdock/react";
import type { ReactNode } from "react";

import { useState, useTransition } from "react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";

type ConnectedAppsProps = {
  /**
   * What ConnectedClientSource.clientsFor answered on the server for the
   * signed-in user; `undefined` while it loads.
   */
  readonly clients: readonly ConnectedClient[] | undefined;
  /** Why the list could not be loaded; shown in place of it. */
  readonly error?: string;
  /** Loads the list again; shown as a button under `error`. */
  readonly onRetry?: () => void;
  /**
   * The server action that calls ConnectedClientSource.revoke for the signed-in
   * user and revalidates the list.
   */
  readonly onRevoke: (client: string) => Promise<ActionResult<unknown>>;
  /** The control shown when no client is connected, such as a link to your docs. */
  readonly connect?: ReactNode;
};

function day(value: string | undefined): ReactNode {
  return value === undefined ? null : (
    <time dateTime={value}>{value.slice(0, 10)}</time>
  );
}

/**
 * The clients the signed-in user authorised to act for them, each with a button
 * that ends the authorisation. The server action takes the principal from the
 * session, never from this component, so a user ends only their own
 * authorisations.
 */
export function ConnectedApps({
  clients,
  error,
  onRetry,
  onRevoke,
  connect,
}: ConnectedAppsProps) {
  const [refusal, setRefusal] = useState<string>();
  const [revoking, setRevoking] = useState<string>();
  const [pending, startTransition] = useTransition();
  if (error !== undefined) {
    return (
      <Alert variant="destructive">
        <AlertTitle>The connected apps did not load</AlertTitle>
        <AlertDescription>
          {error}
          {onRetry === undefined ? null : (
            <Button size="sm" variant="outline" onClick={onRetry}>
              Try again
            </Button>
          )}
        </AlertDescription>
      </Alert>
    );
  }
  if (clients === undefined) {
    return (
      <div aria-busy className="grid gap-4">
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
      </div>
    );
  }
  if (clients.length === 0) {
    return (
      <div className="grid justify-items-start gap-2">
        <p className="text-sm text-muted-foreground">
          No app is connected to your account.
        </p>
        {connect}
      </div>
    );
  }
  return (
    <div className="grid gap-4">
      {refusal === undefined ? null : (
        <p role="alert" className="text-sm text-destructive">
          {refusal}
        </p>
      )}
      <ul className="grid gap-4">
        {clients.map((client) => (
          <li
            key={`${client.id}:${client.tenant ?? ""}`}
            className="flex items-center justify-between gap-4"
          >
            <div className="grid gap-0.5">
              <p className="text-sm font-medium">
                {client.title ?? client.name ?? client.id}
              </p>
              <p className="text-xs text-muted-foreground">
                {client.authorizedAt === undefined ? null : (
                  <>Connected on {day(client.authorizedAt)}</>
                )}
                {client.authorizedAt !== undefined &&
                client.lastUsedAt !== undefined
                  ? ", "
                  : null}
                {client.lastUsedAt === undefined ? null : (
                  <>last used on {day(client.lastUsedAt)}</>
                )}
              </p>
            </div>
            <Button
              size="sm"
              variant="outline"
              disabled={pending}
              onClick={() => {
                setRevoking(client.id);
                startTransition(async () => {
                  const result = await onRevoke(client.id);
                  setRefusal(result.ok ? undefined : result.problem.detail);
                  setRevoking(undefined);
                });
              }}
            >
              {pending && revoking === client.id
                ? "Disconnecting"
                : "Disconnect"}
            </Button>
          </li>
        ))}
      </ul>
    </div>
  );
}
