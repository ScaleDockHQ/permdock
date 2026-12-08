"use client";

import type { CredentialPermissions } from "permdock";
import type { ActionResult } from "permdock/react";

import { useId, useState, useTransition } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

type ApiKeyFormProps = {
  /**
   * The access levels a key may have, each with what credentialPermissions
   * answered on the server for it: `{ preset: "read" }`, a role, a pattern.
   */
  readonly picks: readonly {
    readonly id: string;
    readonly title: string;
    readonly permissions: CredentialPermissions;
  }[];
  /**
   * The server action that builds the pick again from `pick`, runs
   * decideCredential, stores the key's hash and answers the key.
   */
  readonly onCreate: (key: {
    readonly name: string;
    readonly pick: string;
  }) => Promise<ActionResult<{ readonly key: string }>>;
};

const CAUSES = {
  "interactive-only": "needs a signed-in person",
  global: "is not for one organisation",
  "not-held": "is outside what you may hand out",
} as const;

/**
 * A name and an access level for a new API key, with the permissions the key
 * would carry and the ones it may not. The lists are a hint from
 * credentialPermissions: the server action decides with decideCredential, and
 * its refusal is shown under the fields. The key is shown once.
 */
export function ApiKeyForm({ picks, onCreate }: ApiKeyFormProps) {
  const id = useId();
  const [name, setName] = useState("");
  const [picked, setPicked] = useState<string>();
  const [refusal, setRefusal] = useState<string>();
  const [key, setKey] = useState<string>();
  const [pending, startTransition] = useTransition();
  const pick = picks.find((item) => item.id === picked) ?? picks[0];
  if (pick === undefined) {
    return null;
  }
  const { permissions, refused } = pick.permissions;
  return (
    <form
      className="grid gap-4"
      onSubmit={(event) => {
        event.preventDefault();
        startTransition(async () => {
          const result = await onCreate({ name, pick: pick.id });
          if (result.ok) {
            setKey(result.value.key);
            setRefusal(undefined);
            setName("");
          } else {
            setKey(undefined);
            setRefusal(result.problem.detail);
          }
        });
      }}
    >
      <div className="grid gap-2">
        <Label htmlFor={`${id}-name`}>Name</Label>
        <Input
          id={`${id}-name`}
          required
          value={name}
          onChange={(event) => setName(event.target.value)}
        />
      </div>
      <Select
        value={pick.id}
        onValueChange={(next) => {
          if (typeof next === "string") {
            setPicked(next);
          }
        }}
      >
        <SelectTrigger aria-label="Access">
          <SelectValue placeholder="Access" />
        </SelectTrigger>
        <SelectContent>
          {picks.map((item) => (
            <SelectItem key={item.id} value={item.id}>
              {item.title}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <div className="grid gap-2">
        <h4 className="text-sm font-medium">The key may</h4>
        {permissions.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            Nothing: you hold none of these permissions.
          </p>
        ) : (
          <ul className="grid gap-1 text-sm">
            {permissions.map((permission) => (
              <li key={permission.key}>
                {typeof permission.meta.title === "string"
                  ? permission.meta.title
                  : permission.key}
              </li>
            ))}
          </ul>
        )}
      </div>
      {refused.length === 0 ? null : (
        <div className="grid gap-2">
          <h4 className="text-sm font-medium">Left off the key</h4>
          <ul className="grid gap-1 text-xs text-muted-foreground">
            {refused.map((refusedItem) => (
              <li key={refusedItem.permission.key}>
                {refusedItem.permission.key} {CAUSES[refusedItem.cause]}
              </li>
            ))}
          </ul>
        </div>
      )}
      {refusal === undefined ? null : (
        <p role="alert" className="text-sm text-destructive">
          {refusal}
        </p>
      )}
      {key === undefined ? null : (
        <output className="grid gap-1 text-sm">
          Copy the key now. It is not shown again.
          <code className="font-mono text-xs break-all">{key}</code>
        </output>
      )}
      <Button type="submit" disabled={pending || permissions.length === 0}>
        {pending ? "Creating key" : "Create key"}
      </Button>
    </form>
  );
}
