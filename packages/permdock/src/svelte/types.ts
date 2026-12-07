import type { Snippet } from "svelte";
import type { Readable } from "svelte/store";

import type {
  ApprovalHandle,
  ApprovalState,
  ClientPermDock,
  ClientStatus,
  FieldView,
  FilterResult,
  GateMode,
  GateView,
  PermissionSet,
  PermissionState,
  RedactedRow,
  RedactionView,
  ProtectedActionView,
  ProviderOptionsBase,
  SubjectView,
  TenantView,
  RolesOptions,
} from "../client/types.ts";
import type { ActionResult } from "../core/action-result.ts";
import type { ApprovalRequiredDecision, Decision } from "../core/decision.ts";
import type { TokenVerifier } from "../core/interfaces.ts";
import type { ClientBundle, Snapshot } from "../core/snapshot-types.ts";

export type SveltePermDockOptions = ProviderOptionsBase & {
  /**
   * A getter (`() => data.snapshot`) or a readable store re-hydrates the store
   * when it changes; a promise keeps the store `pending` until it settles
   * (render the same promise with `{#await}`).
   */
  readonly snapshot:
    | Snapshot
    | string
    | (() => Snapshot | string)
    | Readable<Snapshot | string>
    | PromiseLike<Snapshot | string>;
  /**
   * A getter (`() => page.params.org`) switches the active tenant (`refresh({
   * tenant })`) when it changes.
   */
  readonly tenant?: string | (() => string | undefined);
  /**
   * The generated bundle (`permdock generate bundle`) that a snapshot written
   * with `omitStatic` points into.
   */
  readonly bundle?: ClientBundle;
  /**
   * A getter is read on every request, so a rotated token applies without a new
   * store.
   */
  readonly headers?:
    | Readonly<Record<string, string>>
    | (() => Readonly<Record<string, string>> | undefined);
  readonly verifier?: TokenVerifier;
  /** What every `<Protected>` renders for a snippet it leaves out. */
  readonly defaults?: PermDockDefaults;
};

/** Snippets for the `<Protected>` slots a component leaves out. */
export type PermDockDefaults = {
  readonly pending?: Snippet;
  readonly denied?: Snippet<[Decision]>;
  readonly approval?: Snippet<[ApprovalRequiredDecision]>;
};

export type {
  ApprovalHandle,
  ApprovalState,
  ClientPermDock,
  ClientStatus,
  FieldView,
  FilterResult,
  GateMode,
  GateView,
  PermissionSet,
  PermissionState,
  ProtectedActionView,
  RedactedRow,
  RedactionView,
  SubjectView,
  TenantView,
  RolesOptions,
};

/**
 * `protectedAction` in Svelte: a readable store of the view, with `run` and
 * `retry`.
 */
export type ProtectedActionReadable<T> = Readable<ProtectedActionView<T>> & {
  readonly run: (input: unknown) => Promise<ActionResult<T>>;
  readonly retry: () => Promise<ActionResult<T> | undefined>;
};
