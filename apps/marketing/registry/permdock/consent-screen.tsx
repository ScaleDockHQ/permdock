"use client";

import type { ConsentDescription } from "permdock";
import type { ActionResult } from "permdock/react";

import { useState, useTransition } from "react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

type ConsentScreenProps = {
  /** The name of the client that asks, from your authorization server. */
  readonly client: string;
  /** What describeConsent answered on the server for the requested delegation. */
  readonly consent: ConsentDescription;
  /**
   * The server action that records the answer with your authorization server
   * and redirects back to the client.
   */
  readonly onDecide: (allow: boolean) => Promise<ActionResult<unknown>>;
};

/**
 * The consent step of an authorization request: each permission the client asks
 * for, grouped by resource, with the operations it runs. A request that names
 * access the policy does not know cannot be allowed here, because the screen
 * has nothing to show for it. The screen describes the request; the
 * authorization server issues the grant and PermDock decides every call made
 * with it.
 */
export function ConsentScreen({
  client,
  consent,
  onDecide,
}: ConsentScreenProps) {
  const [refusal, setRefusal] = useState<string>();
  const [pending, startTransition] = useTransition();
  const unknown = consent.unknown.length > 0;
  const decide = (allow: boolean): void => {
    startTransition(async () => {
      const result = await onDecide(allow);
      setRefusal(result.ok ? undefined : result.problem.detail);
    });
  };
  return (
    <section className="grid gap-6">
      <h2 className="text-sm font-medium">{client} asks for access</h2>
      {unknown ? (
        <Alert variant="destructive">
          <AlertTitle>This request cannot be allowed</AlertTitle>
          <AlertDescription>
            It names access this application does not know:{" "}
            {consent.unknown.join(", ")}.
          </AlertDescription>
        </Alert>
      ) : null}
      {consent.groups.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          {client} asks for no access to your data.
        </p>
      ) : (
        <ul className="grid gap-4">
          {consent.groups.map((group) => (
            <li key={group.resource} className="grid gap-2">
              <h3 className="text-sm font-medium">{group.title}</h3>
              <ul className="grid gap-2">
                {group.entries.map((entry) => (
                  <li key={entry.permission.key} className="grid gap-1">
                    <div className="flex flex-wrap items-center gap-2 text-sm">
                      {entry.title}
                      {entry.readOnly ? (
                        <Badge variant="secondary">Read only</Badge>
                      ) : null}
                      {entry.destructive ? (
                        <Badge variant="destructive">Destructive</Badge>
                      ) : null}
                    </div>
                    {entry.description === undefined ? null : (
                      <p className="text-xs text-muted-foreground">
                        {entry.description}
                      </p>
                    )}
                    {entry.ids === undefined ? null : (
                      <p className="text-xs text-muted-foreground">
                        Only for {entry.ids.join(", ")}
                      </p>
                    )}
                    {entry.operations.length === 0 ? null : (
                      <p className="text-xs text-muted-foreground">
                        Runs{" "}
                        {entry.operations
                          .map((operation) => operation.title ?? operation.name)
                          .join(", ")}
                      </p>
                    )}
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      )}
      {refusal === undefined ? null : (
        <p role="alert" className="text-sm text-destructive">
          {refusal}
        </p>
      )}
      <div className="flex gap-2">
        <Button disabled={pending || unknown} onClick={() => decide(true)}>
          Allow
        </Button>
        <Button
          variant="outline"
          disabled={pending}
          onClick={() => decide(false)}
        >
          Deny
        </Button>
      </div>
    </section>
  );
}
