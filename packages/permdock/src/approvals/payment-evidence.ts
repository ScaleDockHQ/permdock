import type { Instant } from "../core/time.ts";

import { canonicalJson } from "../core/canonical-json.ts";
import { compact, isRecord } from "../core/compact.ts";
import { freezeDeep } from "../core/freeze.ts";
import { sha256Digest } from "../core/sha256.ts";
import { dateAt, isoAt } from "../core/time.ts";

/**
 * What a payer's signed payment authority covers, as `paymentEvidence` checked
 * it against the payment the server is about to make. It supports an approver's
 * judgement and an audit; it never approves anything. It holds no credential:
 * the mandate, token or payload is kept as a digest.
 */
export type PaymentEvidence = {
  readonly protocol: "ap2" | "acp" | "x402";
  /** `sha-256:<base64url>` of the RFC 8785 form of what was checked. */
  readonly digest: string;
  /** The amount covered, an integer in minor units or the asset's atomic units. */
  readonly amount: string;
  /** An upper-case ISO 4217 code, or the x402 asset. */
  readonly currency: string;
  readonly payee: string;
  /** CAIP-2; x402 only. */
  readonly network?: string;
  /** The checkout hash, the checkout session id or the paid resource's URL. */
  readonly reference?: string;
  readonly expiresAt?: string;
  /**
   * The terms are what the payload says it accepted, and PermDock could not
   * compare them with what the payer signed. x402 only: a network other than
   * `eip155`, and an ERC-7710 delegation.
   */
  readonly unsignedTerms?: true;
  readonly checkedAt: string;
};

/**
 * A payment authority whose signature you verified. PermDock reads its terms
 * and never verifies it: pass the claims your AP2 verifier returned, the
 * allowance your payment provider holds for the token, or the payload your x402
 * facilitator reported as valid.
 */
export type VerifiedPayment =
  | { readonly protocol: "ap2"; readonly mandate: unknown }
  | {
      readonly protocol: "acp";
      readonly token: string;
      readonly allowance: unknown;
    }
  | { readonly protocol: "x402"; readonly payment: unknown };

/** The payment about to be made, from your own order row. */
export type PaymentTerms = {
  /** A whole number in minor units, or the asset's atomic units. */
  readonly amount: bigint | number | string;
  readonly currency: string;
  /** The AP2 merchant id, the ACP `merchant_id` or the x402 `payTo`. */
  readonly payee: string;
  /** The checkout the payment belongs to; compared whenever there is one. */
  readonly reference: string;
  /** Required for x402. */
  readonly network?: string;
};

export type PaymentEvidenceRefusal =
  | "malformed"
  | "unsupported"
  | "expired"
  | "amount-not-covered"
  | "currency-mismatch"
  | "payee-mismatch"
  | "network-mismatch"
  | "reference-mismatch";

export type PaymentEvidenceResult =
  | { readonly ok: true; readonly evidence: PaymentEvidence }
  | { readonly ok: false; readonly reason: PaymentEvidenceRefusal };

type Read = {
  readonly amount: bigint;
  /** Whether a smaller payment is covered too. */
  readonly ceiling: boolean;
  readonly currency: string;
  readonly payee: string;
  readonly network?: string;
  readonly reference?: string;
  readonly expiresAt?: number;
  readonly unsignedTerms?: true;
  readonly digestOf: unknown;
};

/** The last instant an ECMAScript date can hold, in seconds. */
const MAX_EPOCH_SECONDS = 8_640_000_000_000;
const WHOLE = /^(?:0|[1-9]\d{0,77})$/u;
const ISO_4217 = /^[A-Za-z]{3}$/u;

function wholeAmount(value: unknown): bigint | undefined {
  if (typeof value === "bigint") {
    return value >= 0n ? value : undefined;
  }
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0
      ? BigInt(value)
      : undefined;
  }
  return typeof value === "string" && WHOLE.test(value)
    ? BigInt(value)
    : undefined;
}

const text = (value: unknown): string | undefined =>
  typeof value === "string" && value !== "" ? value : undefined;

/** ISO 4217 codes compare in upper case; a token contract compares as written. */
const currencyOf = (value: string): string =>
  ISO_4217.test(value) ? value.toUpperCase() : value;

/** A closed AP2 v0.2 Payment Mandate. An open one names no payment yet. */
function readAp2(mandate: unknown): Read | PaymentEvidenceRefusal {
  if (!isRecord(mandate)) {
    return "malformed";
  }
  if (mandate["vct"] !== "mandate.payment.1") {
    return "unsupported";
  }
  const { payee, payment_amount: paid, transaction_id, exp } = mandate;
  if (!isRecord(payee) || !isRecord(paid)) {
    return "malformed";
  }
  const amount = wholeAmount(paid["amount"]);
  const currency = text(paid["currency"]);
  const merchant = text(payee["id"]);
  const reference = text(transaction_id);
  if (
    amount === undefined ||
    currency === undefined ||
    merchant === undefined ||
    reference === undefined ||
    (exp !== undefined &&
      (typeof exp !== "number" || !(Math.abs(exp) <= MAX_EPOCH_SECONDS)))
  ) {
    return "malformed";
  }
  return compact<Read>({
    amount,
    ceiling: false,
    currency,
    payee: merchant,
    reference,
    expiresAt: exp === undefined ? undefined : exp * 1000,
    digestOf: mandate,
  });
}

/** The `allowance` of an ACP 2026-04-17 delegated payment token. */
function readAcp(
  token: string,
  allowance: unknown,
): Read | PaymentEvidenceRefusal {
  if (!isRecord(allowance) || token === "") {
    return "malformed";
  }
  if (allowance["reason"] !== "one_time") {
    return "unsupported";
  }
  const amount = wholeAmount(allowance["max_amount"]);
  const currency = text(allowance["currency"]);
  const payee = text(allowance["merchant_id"]);
  const reference = text(allowance["checkout_session_id"]);
  const expiresAt = Date.parse(text(allowance["expires_at"]) ?? "");
  if (
    amount === undefined ||
    currency === undefined ||
    payee === undefined ||
    reference === undefined ||
    Number.isNaN(expiresAt)
  ) {
    return "malformed";
  }
  return {
    amount,
    ceiling: true,
    currency,
    payee,
    reference,
    expiresAt,
    digestOf: { token, allowance },
  };
}

/** EVM addresses are hex, with an optional checksum in the letter case. */
const sameAddress = (signed: unknown, accepted: string): boolean =>
  typeof signed === "string" && signed.toLowerCase() === accepted.toLowerCase();

/**
 * Holds the `accepted` terms of an x402 payment on `eip155` to what the payer
 * signed: an EIP-3009 authorization (`exact` only) or a Permit2 one. Returns
 * the instant the authorization ends.
 */
function signedEvmTerms(
  accepted: {
    readonly scheme: "exact" | "upto";
    readonly amount: bigint;
    readonly asset: string;
    readonly payTo: string;
  },
  payload: Readonly<Record<string, unknown>>,
): number | "unsigned" | PaymentEvidenceRefusal {
  const eip3009 = payload["authorization"];
  const permit2 = payload["permit2Authorization"];
  const exact = accepted.scheme === "exact";
  if (eip3009 === undefined && permit2 === undefined) {
    return exact && text(payload["permissionContext"]) !== undefined
      ? "unsigned"
      : "malformed";
  }
  if (eip3009 !== undefined && (permit2 !== undefined || !exact)) {
    return "malformed";
  }
  const signed = eip3009 ?? permit2;
  if (!isRecord(signed)) {
    return "malformed";
  }
  const { permitted, witness } = signed;
  const permit = isRecord(permitted) ? permitted : {};
  const ends = wholeAmount(
    text(permit2 === undefined ? signed["validBefore"] : signed["deadline"]),
  );
  const value = wholeAmount(
    text(permit2 === undefined ? signed["value"] : permit["amount"]),
  );
  if (
    ends === undefined ||
    ends > BigInt(MAX_EPOCH_SECONDS) ||
    value === undefined
  ) {
    return "malformed";
  }
  if (permit2 !== undefined && !sameAddress(permit["token"], accepted.asset)) {
    return "currency-mismatch";
  }
  if (value !== accepted.amount) {
    return "amount-not-covered";
  }
  const to =
    permit2 === undefined
      ? signed["to"]
      : isRecord(witness)
        ? witness["to"]
        : undefined;
  return sameAddress(to, accepted.payTo)
    ? Number(ends) * 1000
    : "payee-mismatch";
}

/**
 * An x402 v2 `PaymentPayload`. Its `accepted` requirements are a copy the payer
 * did not sign, so they are held to the signed authorization where there is one
 * to read.
 */
function readX402(payment: unknown): Read | PaymentEvidenceRefusal {
  if (!isRecord(payment)) {
    return "malformed";
  }
  if (payment["x402Version"] !== 2) {
    return "unsupported";
  }
  const { accepted, payload, resource } = payment;
  if (!isRecord(accepted) || !isRecord(payload)) {
    return "malformed";
  }
  const scheme = accepted["scheme"];
  if (scheme !== "exact" && scheme !== "upto") {
    return "unsupported";
  }
  const amount = wholeAmount(text(accepted["amount"]));
  const currency = text(accepted["asset"]);
  const payee = text(accepted["payTo"]);
  const network = text(accepted["network"]);
  if (
    amount === undefined ||
    currency === undefined ||
    payee === undefined ||
    network === undefined
  ) {
    return "malformed";
  }
  const signed = network.startsWith("eip155:")
    ? signedEvmTerms({ scheme, amount, asset: currency, payTo: payee }, payload)
    : "unsigned";
  if (typeof signed === "string" && signed !== "unsigned") {
    return signed;
  }
  return compact<Read>({
    amount,
    ceiling: scheme === "upto",
    currency,
    payee,
    network,
    reference: isRecord(resource) ? text(resource["url"]) : undefined,
    expiresAt: signed === "unsigned" ? undefined : signed,
    unsignedTerms: signed === "unsigned" ? true : undefined,
    digestOf: payment,
  });
}

function read(payment: VerifiedPayment): Read | PaymentEvidenceRefusal {
  switch (payment.protocol) {
    case "ap2":
      return readAp2(payment.mandate);
    case "acp":
      return readAcp(payment.token, payment.allowance);
    case "x402":
      return readX402(payment.payment);
    default: {
      payment satisfies never;
      return "unsupported";
    }
  }
}

function mismatch(
  found: Read,
  terms: PaymentTerms,
  now: number,
): PaymentEvidenceRefusal | undefined {
  const amount = wholeAmount(terms.amount);
  if (amount === undefined) {
    return "malformed";
  }
  if (found.expiresAt !== undefined && !(found.expiresAt > now)) {
    return "expired";
  }
  if (currencyOf(found.currency) !== currencyOf(terms.currency)) {
    return "currency-mismatch";
  }
  if (found.ceiling ? amount > found.amount : amount !== found.amount) {
    return "amount-not-covered";
  }
  if (found.payee !== terms.payee) {
    return "payee-mismatch";
  }
  if (found.network !== terms.network) {
    return "network-mismatch";
  }
  return found.reference !== undefined && found.reference !== terms.reference
    ? "reference-mismatch"
    : undefined;
}

/**
 * Compares a verified payment authority with the payment your server is about
 * to make, and returns what to record on the approval request. A match is
 * evidence of what the payer signed. It grants nothing: `decide` and the
 * approval still run.
 */
export function paymentEvidence(
  payment: VerifiedPayment,
  terms: PaymentTerms,
  options: { readonly now?: Instant } = {},
): PaymentEvidenceResult {
  const found = read(payment);
  if (typeof found === "string") {
    return { ok: false, reason: found };
  }
  const now = dateAt(options.now);
  const reason = mismatch(found, terms, now.getTime());
  if (reason !== undefined) {
    return { ok: false, reason };
  }
  return {
    ok: true,
    evidence: freezeDeep(
      compact<PaymentEvidence>({
        protocol: payment.protocol,
        digest: sha256Digest(canonicalJson(found.digestOf)),
        amount: String(found.amount),
        currency: currencyOf(found.currency),
        payee: found.payee,
        network: found.network,
        reference: found.reference,
        expiresAt:
          found.expiresAt === undefined ? undefined : isoAt(found.expiresAt),
        unsignedTerms: found.unsignedTerms,
        checkedAt: now.toISOString(),
      }),
    ),
  };
}
