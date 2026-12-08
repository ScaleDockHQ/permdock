"use client";

import type { ActionResult } from "permdock/react";

import { useAssignableRoles } from "permdock/react";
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

type InviteMemberFormProps = {
  /**
   * The server action that runs decideInvitation, stores the granted invitation
   * and sends the email.
   */
  readonly onInvite: (invite: {
    readonly email: string;
    readonly role: string;
  }) => Promise<ActionResult<unknown>>;
};

/**
 * An address and one of the roles the signed-in user may hand out in the active
 * tenant. It renders nothing when they may hand out none. The role list is a
 * hint: the server action decides with decideInvitation, and its refusal is
 * shown under the fields.
 */
export function InviteMemberForm({ onInvite }: InviteMemberFormProps) {
  const roles = useAssignableRoles();
  const id = useId();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<string>();
  const [refusal, setRefusal] = useState<string>();
  const [sentTo, setSentTo] = useState<string>();
  const [pending, startTransition] = useTransition();
  const picked = role ?? roles[0]?.key;
  if (picked === undefined) {
    return null;
  }
  return (
    <form
      className="grid gap-4"
      onSubmit={(event) => {
        event.preventDefault();
        startTransition(async () => {
          const result = await onInvite({ email, role: picked });
          if (result.ok) {
            setSentTo(email);
            setRefusal(undefined);
            setEmail("");
          } else {
            setSentTo(undefined);
            setRefusal(result.problem.detail);
          }
        });
      }}
    >
      <div className="grid gap-2">
        <Label htmlFor={`${id}-email`}>Email</Label>
        <Input
          id={`${id}-email`}
          type="email"
          autoComplete="email"
          required
          value={email}
          onChange={(event) => setEmail(event.target.value)}
        />
      </div>
      <Select
        value={picked}
        onValueChange={(next) => {
          if (typeof next === "string") {
            setRole(next);
          }
        }}
      >
        <SelectTrigger aria-label="Role">
          <SelectValue placeholder="Role" />
        </SelectTrigger>
        <SelectContent>
          {roles.map((item) => (
            <SelectItem key={item.key} value={item.key}>
              {typeof item.meta.title === "string" ? item.meta.title : item.key}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {refusal === undefined ? null : (
        <p role="alert" className="text-sm text-destructive">
          {refusal}
        </p>
      )}
      {sentTo === undefined ? null : (
        <output className="text-sm text-muted-foreground">
          Invitation sent to {sentTo}
        </output>
      )}
      <Button type="submit" disabled={pending}>
        {pending ? "Sending invitation" : "Send invitation"}
      </Button>
    </form>
  );
}
