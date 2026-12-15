import type { ApprovalRequest } from "../approvals/types.ts";
import type { DecisionEvent, SinkEvent } from "../core/event-types.ts";
import type { DecisionSink } from "../core/interfaces.ts";

import { compact } from "../core/compact.ts";
import { epochSeconds, rfc3339, secondsOf } from "../core/time.ts";

const DAY_SECONDS = 86_400;

/** The longest six months: Article 19(1) and Article 26(6) of the AI Act. */
export const AI_RECORD_MIN_DAYS = 184;

/** The AI system a record belongs to. */
export type AiSystem = {
  readonly name: string;
  /** Change it with every release, so a change in behaviour can be traced. */
  readonly version: string;
  /** Who uses the system, when the provider keeps the log for a deployer. */
  readonly deployer?: string;
};

/**
 * Why Article 12(2) asks for the record: `risk` is point (a), `post-market`
 * point (b), `operation` point (c).
 */
export type AiRecordPurpose = "risk" | "post-market" | "operation";

/** What a person decided about an action of the system (Article 14). */
export type AiOversight = {
  readonly request: string;
  /** Joins the request to its decision events. */
  readonly token: string;
  readonly permission: string;
  readonly resource: ApprovalRequest["resource"];
  readonly outcome: "approved" | "rejected" | "expired";
  /** `false` when nobody decided: it expired, or the system cancelled it. */
  readonly human: boolean;
  readonly by?: string;
  readonly approvals?: ApprovalRequest["approvals"];
  readonly note?: string;
  readonly principal?: string;
  readonly agent?: { readonly id: string; readonly kind: string };
};

export type AiRecord = {
  readonly v: 1;
  readonly id: string;
  readonly at: string;
  /** Delete the record no earlier than this instant. */
  readonly retainUntil: string;
  readonly system: AiSystem;
  readonly purposes: readonly AiRecordPurpose[];
} & (
  | { readonly kind: "decision"; readonly decision: DecisionEvent }
  | { readonly kind: "oversight"; readonly oversight: AiOversight }
);

export type AiRecordSinkOptions = {
  readonly system: AiSystem;
  /** Appends the records to storage you control. A rejection is the sink's. */
  readonly write: (records: readonly AiRecord[]) => void | Promise<void>;
  /** Days to keep a record; default and minimum 184. */
  readonly retainDays?: number;
  /**
   * The other Union or national law that requires fewer than 184 days. Without
   * it a shorter `retainDays` throws.
   */
  readonly shorterRetentionBasis?: string;
  /**
   * Which decisions the AI system made. Default: every decision with an
   * `actor`.
   */
  readonly include?: (event: DecisionEvent) => boolean;
};

export type AiRecordSink = DecisionSink & {
  /**
   * Records how a person answered an approval request. Call it with the request
   * once it is resolved or expired; a pending one throws.
   */
  readonly oversight: (request: ApprovalRequest) => Promise<void>;
};

function retention(options: AiRecordSinkOptions): number {
  const days = options.retainDays ?? AI_RECORD_MIN_DAYS;
  if (!Number.isSafeInteger(days) || days < 1) {
    throw new RangeError("PermDock: retainDays is a whole number of days");
  }
  const basis = options.shorterRetentionBasis?.trim() ?? "";
  if (days < AI_RECORD_MIN_DAYS && basis === "") {
    throw new RangeError(
      `PermDock: retainDays is at least ${String(AI_RECORD_MIN_DAYS)} (six months) unless shorterRetentionBasis names the law that requires less`,
    );
  }
  return days;
}

function purposesOf(event: DecisionEvent): readonly AiRecordPurpose[] {
  const risk =
    event.outcome !== "granted" || event.matched?.breakGlass === true;
  return risk
    ? ["risk", "post-market", "operation"]
    : ["post-market", "operation"];
}

function oversightOf(
  request: ApprovalRequest,
  outcome: AiOversight["outcome"],
): AiOversight {
  const { principal, actor } = request.subject;
  return compact<AiOversight>({
    request: request.id,
    token: request.token,
    permission: request.permission,
    resource: request.resource,
    outcome,
    human:
      outcome !== "expired" &&
      request.resolvedBy !== undefined &&
      !request.resolvedBy.startsWith("system:"),
    by: request.resolvedBy,
    approvals: request.approvals,
    note: request.note,
    principal: principal?.id,
    agent: actor,
  });
}

/**
 * A `DecisionSink` that keeps the log Articles 12, 14, 19 and 26 of the EU AI
 * Act ask of a high-risk AI system, as far as it concerns what the system was
 * allowed to do. It classifies and dates each record; your `write` stores it.
 */
export function aiRecordSink(options: AiRecordSinkOptions): AiRecordSink {
  const { system, write } = options;
  if (system.name === "" || system.version === "") {
    throw new TypeError("PermDock: an AI system has a name and a version");
  }
  const days = retention(options);
  const include =
    options.include ??
    ((event: DecisionEvent): boolean => event.subject.actor !== undefined);
  const base = (
    at: string,
  ): Pick<AiRecord, "v" | "id" | "at" | "retainUntil" | "system"> => ({
    v: 1,
    id: crypto.randomUUID(),
    at,
    retainUntil: rfc3339(
      (secondsOf(at) ?? epochSeconds()) + days * DAY_SECONDS,
    ),
    system,
  });
  return {
    name: "ai-records",
    async write(events: readonly SinkEvent[]): Promise<void> {
      const records = events.flatMap((event): AiRecord[] =>
        event.type === "decision" && include(event)
          ? [
              {
                ...base(event.at),
                kind: "decision",
                purposes: purposesOf(event),
                decision: event,
              },
            ]
          : [],
      );
      if (records.length > 0) {
        await write(records);
      }
    },
    async oversight(request: ApprovalRequest): Promise<void> {
      if (request.status === "pending") {
        throw new TypeError("PermDock: the approval request is still pending");
      }
      const oversight = oversightOf(request, request.status);
      await write([
        {
          ...base(request.resolvedAt ?? request.expiresAt),
          kind: "oversight",
          purposes:
            oversight.outcome === "approved"
              ? ["operation"]
              : ["risk", "operation"],
          oversight,
        },
      ]);
    },
  };
}
