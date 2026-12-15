import { describe, expect, it } from "vitest";

import type {
  PaymentTerms,
  VerifiedPayment,
} from "../../src/approvals/index.ts";

import {
  memoryApprovalStore,
  parseApprovalRequest,
  paymentEvidence,
  requestApproval,
  resumeDecision,
} from "../../src/approvals/index.ts";

const now = { epochMilliseconds: Date.parse("2026-12-15T12:00:00Z") };
const at = (seconds: number): number =>
  Math.floor(now.epochMilliseconds / 1000) + seconds;

const mandate = {
  vct: "mandate.payment.1",
  transaction_id: "NivWhuqfzcvZNapvIEJ2-3tsdQLkiuIcye2g46WVgX8",
  payee: { id: "merchant_1", name: "Demo Merchant" },
  payment_amount: { amount: 19_900, currency: "EUR" },
  payment_instrument: { id: "card_1", type: "card" },
  exp: at(60),
};
const ap2 = (over: object = {}): VerifiedPayment => ({
  protocol: "ap2",
  mandate: { ...mandate, ...over },
});
const order: PaymentTerms = {
  amount: 19_900,
  currency: "EUR",
  payee: "merchant_1",
  reference: mandate.transaction_id,
};

const allowance = {
  reason: "one_time",
  max_amount: 20_000,
  currency: "eur",
  checkout_session_id: "cs_1",
  merchant_id: "acme",
  expires_at: "2026-12-15T13:00:00Z",
};
const acp = (over: object = {}): VerifiedPayment => ({
  protocol: "acp",
  token: "vt_secret",
  allowance: { ...allowance, ...over },
});
const session: PaymentTerms = {
  amount: 19_900n,
  currency: "EUR",
  payee: "acme",
  reference: "cs_1",
};

const accepted = {
  scheme: "exact",
  network: "eip155:8453",
  amount: "10000",
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  payTo: "0x209693Bc6afc0C5328bA36FaF03C514EF312287C",
  maxTimeoutSeconds: 60,
};
const authorization = {
  from: "0x857b06519E91e3A54538791bDbb0E22373e36b66",
  to: accepted.payTo.toLowerCase(),
  value: accepted.amount,
  validAfter: "0",
  validBefore: String(at(60)),
  nonce: "0x01",
};
const permit2 = {
  from: authorization.from,
  permitted: { token: accepted.asset, amount: accepted.amount },
  spender: "0x402085c248EeA27D92E8b30b2C58ed07f9E20001",
  deadline: String(at(60)),
  nonce: "1",
  witness: { to: accepted.payTo, validAfter: "0" },
};
const signed = (over: object): object => ({
  payload: {
    signature: "0xsecret",
    authorization: { ...authorization, ...over },
  },
});
const permitted = (over: object): object => ({
  payload: {
    signature: "0xsecret",
    permit2Authorization: { ...permit2, ...over },
  },
});
const x402 = (over: object = {}, outer: object = {}): VerifiedPayment => ({
  protocol: "x402",
  payment: {
    x402Version: 2,
    resource: { url: "https://api.example.com/report" },
    accepted: { ...accepted, ...over },
    payload: { signature: "0xsecret", authorization },
    ...outer,
  },
});
const call: PaymentTerms = {
  amount: "10000",
  currency: accepted.asset,
  payee: accepted.payTo,
  network: accepted.network,
  reference: "https://api.example.com/report",
};

describe(paymentEvidence, () => {
  it.each<[string, VerifiedPayment, PaymentTerms, string]>([
    [
      "an open mandate",
      ap2({ vct: "mandate.payment.open.1" }),
      order,
      "unsupported",
    ],
    ["an AP2 v0.1 mandate", ap2({ vct: undefined }), order, "unsupported"],
    ["no mandate", { protocol: "ap2", mandate: "eyJ" }, order, "malformed"],
    [
      "a decimal amount",
      ap2({ payment_amount: { amount: 199.5, currency: "EUR" } }),
      order,
      "malformed",
    ],
    ["an expiry beyond a date", ap2({ exp: 1e300 }), order, "malformed"],
    ["an expired mandate", ap2({ exp: at(0) }), order, "expired"],
    [
      "a smaller amount",
      ap2(),
      { ...order, amount: 19_901 },
      "amount-not-covered",
    ],
    [
      "a larger amount",
      ap2(),
      { ...order, amount: 19_899 },
      "amount-not-covered",
    ],
    [
      "another currency",
      ap2(),
      { ...order, currency: "USD" },
      "currency-mismatch",
    ],
    [
      "another payee",
      ap2(),
      { ...order, payee: "merchant_2" },
      "payee-mismatch",
    ],
    [
      "another checkout",
      ap2(),
      { ...order, reference: "other" },
      "reference-mismatch",
    ],
    ["terms that are no amount", ap2(), { ...order, amount: -1 }, "malformed"],
    [
      "a reusable token",
      acp({ reason: "subscription" }),
      session,
      "unsupported",
    ],
    [
      "a token without an expiry",
      acp({ expires_at: undefined }),
      session,
      "malformed",
    ],
    [
      "an expired token",
      acp({ expires_at: "2026-12-15T12:00:00Z" }),
      session,
      "expired",
    ],
    [
      "more than the allowance",
      acp(),
      { ...session, amount: 20_001 },
      "amount-not-covered",
    ],
    [
      "another session",
      acp(),
      { ...session, reference: "cs_2" },
      "reference-mismatch",
    ],
    ["x402 version 1", x402({}, { x402Version: 1 }), call, "unsupported"],
    [
      "an unknown scheme",
      x402({ scheme: "batch-settlement" }),
      call,
      "unsupported",
    ],
    ["no scheme payload", x402({}, { payload: undefined }), call, "malformed"],
    [
      "another network",
      x402(),
      { ...call, network: "eip155:1" },
      "network-mismatch",
    ],
    [
      "terms without a network",
      x402(),
      {
        ...session,
        amount: "10000",
        currency: accepted.asset,
        payee: accepted.payTo,
      },
      "network-mismatch",
    ],
    [
      "another resource",
      x402(),
      { ...call, reference: "https://api.example.com/other" },
      "reference-mismatch",
    ],
    [
      "less than an exact payment",
      x402(),
      { ...call, amount: "9999" },
      "amount-not-covered",
    ],
    [
      "an authorization to another address",
      x402({}, signed({ to: "0xATTACKER" })),
      call,
      "payee-mismatch",
    ],
    [
      "an authorization of another value",
      x402({}, signed({ value: "1" })),
      call,
      "amount-not-covered",
    ],
    [
      "an authorization that ended",
      x402({}, signed({ validBefore: String(at(0)) })),
      call,
      "expired",
    ],
    [
      "an authorization without an end",
      x402({}, signed({ validBefore: undefined })),
      call,
      "malformed",
    ],
    [
      "an authorization beyond a date",
      x402({}, signed({ validBefore: "9".repeat(60) })),
      call,
      "malformed",
    ],
    [
      "a permit for another address",
      x402({}, permitted({ witness: { to: "0xATTACKER" } })),
      call,
      "payee-mismatch",
    ],
    [
      "a permit without a witness",
      x402({}, permitted({ witness: undefined })),
      call,
      "payee-mismatch",
    ],
    [
      "a permit for another token",
      x402({}, permitted({ permitted: { token: "0xOTHER", amount: "10000" } })),
      call,
      "currency-mismatch",
    ],
    [
      "a permit with another ceiling",
      x402(
        { scheme: "upto" },
        permitted({ permitted: { token: accepted.asset, amount: "5" } }),
      ),
      { ...call, amount: 1 },
      "amount-not-covered",
    ],
    [
      "a permit that ended",
      x402({ scheme: "upto" }, permitted({ deadline: String(at(-1)) })),
      { ...call, amount: 1 },
      "expired",
    ],
    [
      "an upto payment with an exact authorization",
      x402({ scheme: "upto" }),
      { ...call, amount: 1 },
      "malformed",
    ],
    [
      "two authorizations",
      x402({}, { payload: { authorization, permit2Authorization: permit2 } }),
      call,
      "malformed",
    ],
    [
      "an EVM payload with nothing signed",
      x402({}, { payload: { signature: "0xsecret" } }),
      call,
      "malformed",
    ],
    [
      "an authorization that is no object",
      x402({}, { payload: { authorization: "0x" } }),
      call,
      "malformed",
    ],
  ])("refuses %s", (_name, payment, terms, reason) => {
    expect(paymentEvidence(payment, terms, { now })).toStrictEqual({
      ok: false,
      reason,
    });
  });

  it("records the terms of an AP2 mandate", () => {
    expect(paymentEvidence(ap2(), order, { now })).toMatchObject({
      ok: true,
      evidence: {
        protocol: "ap2",
        amount: "19900",
        currency: "EUR",
        payee: "merchant_1",
        reference: mandate.transaction_id,
        expiresAt: "2026-12-15T12:01:00.000Z",
        checkedAt: "2026-12-15T12:00:00.000Z",
      },
    });
  });

  it("accepts a payment within an ACP allowance and an x402 upto ceiling", () => {
    expect(paymentEvidence(acp(), session, { now })).toMatchObject({
      ok: true,
      evidence: { amount: "20000", currency: "EUR" },
    });
    expect(
      paymentEvidence(
        x402({ scheme: "upto" }, permitted({})),
        { ...call, amount: 1 },
        { now },
      ),
    ).toMatchObject({ ok: true, evidence: { network: "eip155:8453" } });
  });

  it("takes the expiry of an x402 payment from what the payer signed", () => {
    for (const outer of [{}, permitted({})]) {
      const result = paymentEvidence(x402({}, outer), call, { now });
      expect(result).toMatchObject({
        ok: true,
        evidence: { expiresAt: "2026-12-15T12:01:00.000Z" },
      });
      expect(result).not.toHaveProperty("evidence.unsignedTerms");
    }
  });

  it("says when it could not compare x402 terms with a signature", () => {
    const network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    for (const [payment, terms] of [
      [
        x402({ network }, { payload: { transaction: "AQ" } }),
        { ...call, network },
      ],
      [x402({}, { payload: { permissionContext: "0x01" } }), call],
    ] as const) {
      expect(paymentEvidence(payment, terms, { now })).toMatchObject({
        ok: true,
        evidence: { unsignedTerms: true },
      });
    }
  });

  it("keeps no credential in the evidence", () => {
    const results = [
      paymentEvidence(acp(), session, { now }),
      paymentEvidence(x402(), call, { now }),
    ];
    expect(JSON.stringify(results)).not.toMatch(/secret/u);
    expect(results).toMatchObject([{ ok: true }, { ok: true }]);
  });
});

describe("payment evidence on an approval request", () => {
  const subject = {
    principal: { id: "u_ada", roles: ["member"] },
    context: {},
  } as const;
  const permission = {
    key: "payment.send",
    scope: "payment:send",
    resource: "payment",
  };
  const decision = {
    outcome: "approval-required",
    reason: "human",
    grant: { role: null, permission: "payment.send", approval: "human" },
    token: "pd1.token",
  } as const;

  it("does not approve the request and survives a round trip", async () => {
    const result = paymentEvidence(ap2(), order, { now });
    const evidence = result.ok ? [result.evidence] : [];
    const store = memoryApprovalStore();
    const request = await requestApproval(store, decision, {
      permission,
      subject,
      evidence,
    });
    expect(request).toMatchObject({ status: "pending", evidence });
    expect(parseApprovalRequest(JSON.stringify(request))).toStrictEqual(
      request,
    );
    await expect(
      resumeDecision({
        decision,
        permission,
        subject,
        store,
        resource: { type: "payment" },
        adapter: "server",
        token: "pd1.token",
      }),
    ).resolves.toMatchObject({ outcome: "denied" });
  });

  it("refuses a stored request whose evidence has another shape", async () => {
    const store = memoryApprovalStore();
    const request = await requestApproval(store, decision, {
      permission,
      subject,
    });
    expect(
      parseApprovalRequest({ ...request, evidence: [{ protocol: "ap2" }] }),
    ).toBeNull();
  });
});
