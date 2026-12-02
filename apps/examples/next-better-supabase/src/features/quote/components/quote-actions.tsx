"use client";

export { QuoteTools } from "./quote-tools.tsx";

import type { Route } from "next";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useProtectedAction } from "permdock/react";

import { Button } from "@/components/ui/button";

import type { QuoteRecord } from "../quote-record.ts";

import { permissions } from "../../../permissions.ts";
import { needsStepUp } from "../../auth/step-up.ts";
import {
  approveQuote,
  deleteQuote,
  renameQuote,
  sendQuote,
} from "../quote-actions.ts";

function ActionButton(props: {
  readonly label: string;
  readonly disabled: boolean;
  readonly onClick: () => void;
}) {
  return (
    <Button size="sm" disabled={props.disabled} onClick={props.onClick}>
      {props.label}
    </Button>
  );
}

function RenameButton(props: { readonly quote: QuoteRecord }) {
  const handle = useProtectedAction(
    renameQuote,
    permissions.quotes.update,
    props.quote,
  );
  return (
    <ActionButton
      label="Rename"
      disabled={!handle.gate.allowed}
      onClick={() => {
        void handle.run([
          props.quote.id,
          {
            title: `${props.quote.title} revised`,
            organizationId: props.quote.organization_id,
          },
        ]);
      }}
    />
  );
}

function SendButton(props: { readonly quote: QuoteRecord }) {
  const handle = useProtectedAction(
    sendQuote,
    permissions.quotes.send,
    props.quote,
  );
  return (
    <ActionButton
      label="Send"
      disabled={!handle.gate.allowed}
      onClick={() => {
        void handle.run({
          id: props.quote.id,
          organizationId: props.quote.organization_id,
        });
      }}
    />
  );
}

function ApproveButton(props: { readonly quote: QuoteRecord }) {
  const handle = useProtectedAction(
    approveQuote,
    permissions.quotes.approve,
    props.quote,
  );
  const token = handle.approval?.token;
  return (
    <ActionButton
      label="Approve"
      disabled={!handle.gate.allowed && token === undefined}
      onClick={() => {
        void (token === undefined
          ? handle.run({
              id: props.quote.id,
              organizationId: props.quote.organization_id,
            })
          : handle.retry());
      }}
    />
  );
}

/**
 * Deleting a draft needs an `aal2` session (`supabaseMfa()` in the policy). An
 * owner signed in with a password holds the role but not the assurance, so the
 * snapshot denies with `insufficient-user-authentication` and the button links
 * to the step-up page instead.
 */
function DeleteButton(props: { readonly quote: QuoteRecord }) {
  const pathname = usePathname();
  const handle = useProtectedAction(
    deleteQuote,
    permissions.quotes.delete,
    props.quote,
  );
  if (needsStepUp(handle.gate.decision)) {
    const locale = pathname.split("/")[1] ?? "en";
    const href = `/${locale}/step-up?next=${encodeURIComponent(pathname)}`;
    return (
      <Button
        size="sm"
        variant="outline"
        nativeButton={false}
        // SAFETY: the step-up page is a route under the same locale segment.
        render={<Link href={href as Route} />}
        data-testid="delete-step-up"
      >
        Verify to delete
      </Button>
    );
  }
  return (
    <ActionButton
      label="Delete"
      disabled={!handle.gate.allowed}
      onClick={() => {
        void handle.run({
          id: props.quote.id,
          organizationId: props.quote.organization_id,
        });
      }}
    />
  );
}

/** Rename, send, approve and delete. Approve retries with the approval token. */
export function QuoteActions(props: { readonly quote: QuoteRecord }) {
  return (
    <div className="flex flex-wrap gap-2">
      <RenameButton quote={props.quote} />
      <SendButton quote={props.quote} />
      <ApproveButton quote={props.quote} />
      <DeleteButton quote={props.quote} />
    </div>
  );
}
