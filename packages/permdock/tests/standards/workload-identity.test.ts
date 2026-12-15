import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { WorkloadTrust } from "../../src/jwt/index.ts";

import { decodeClaims } from "../../src/jwt/header.ts";
import { subjectFromWimse, workloadTrust } from "../../src/jwt/index.ts";
import {
  CREDS_WIT,
  IDENTITY_SERVER_JWK,
  SIGNED_GET,
  SIGNED_POST,
  WPT_REQUEST,
} from "./wimse-vectors.ts";

const trust = workloadTrust({
  trustDomains: { "example.com": { keys: [IDENTITY_SERVER_JWK] } },
});

/** Trusts the WIT as it stands: the draft publishes no key to verify it with. */
const unverified: WorkloadTrust = {
  verify: (token) => {
    const claims = decodeClaims(token) ?? {};
    const id = String(claims["sub"]);
    return Promise.resolve({
      ok: true,
      claims,
      principal: {
        id,
        kind: "workload",
        issuer: "wimse://example.com",
        trustDomain: "example.com",
      },
    });
  },
};

describe("workload identity", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  describe("draft-ietf-wimse-workload-creds-03", () => {
    it("verifies the example WIT against its identity server key", async () => {
      vi.setSystemTime(1_745_508_910_000);
      expect(
        await trust.verify(CREDS_WIT, "wit", { typ: ["wit+jwt"] }),
      ).toMatchObject({
        ok: true,
        principal: {
          id: "wimse://example.com/specific-workload",
          kind: "workload",
          issuer: "wimse://example.com",
        },
      });
    });

    it("refuses it after its exp", async () => {
      vi.setSystemTime(1_745_512_600_000);
      expect(
        await trust.verify(CREDS_WIT, "wit", { typ: ["wit+jwt"] }),
      ).toMatchObject({ ok: false, cause: "expired" });
    });
  });

  describe("draft-ietf-wimse-wpt-02", () => {
    const incoming = () =>
      new Request(WPT_REQUEST.url, {
        method: "POST",
        body: '{"do stuff":"please"}',
        headers: {
          "Content-Type": "application/json",
          "Workload-Identity-Token": WPT_REQUEST.wit,
          Authorization: WPT_REQUEST.authorization,
        },
      });

    it("refuses the example request after the exp of its proof", async () => {
      vi.setSystemTime(1_745_510_100_000);
      const subject = await subjectFromWimse(incoming(), {
        trust,
        origin: "https://workload.example.com",
      });
      expect(subject.principal).toBeNull();
    });

    it("accepts the example request", async () => {
      vi.setSystemTime(1_745_509_900_000);
      const subject = await subjectFromWimse(incoming(), {
        trust,
        origin: "https://workload.example.com",
      });
      expect(subject.principal?.id).toBe(
        "wimse://example.com/specific-workload",
      );
    });
  });

  describe("draft-ietf-wimse-http-signature-09", () => {
    beforeEach(() => {
      vi.setSystemTime(1_789_405_140_000);
    });

    const get = () =>
      new Request(SIGNED_GET.url, {
        headers: {
          "Workload-Identity-Token": SIGNED_GET.wit,
          "Signature-Input": SIGNED_GET.input,
          Signature: SIGNED_GET.signature,
        },
      });
    const post = (body: string) =>
      new Request(SIGNED_POST.url, {
        method: "POST",
        body,
        headers: {
          "Content-Type": "application/json",
          "Content-Digest": SIGNED_POST.digest,
          "Workload-Identity-Token": SIGNED_POST.wit,
          "Signature-Input": SIGNED_POST.input,
          Signature: SIGNED_POST.signature,
        },
      });

    it("refuses the example requests for another body, or when the app cannot sign its response", async () => {
      const origin = "https://svcc.example.com";
      const changed = await subjectFromWimse(post("{}"), {
        trust: unverified,
        origin,
        signsResponses: true,
      });
      expect(changed.principal).toBeNull();
      const unsigned = await subjectFromWimse(post(SIGNED_POST.body), {
        trust: unverified,
        origin,
      });
      expect(unsigned.principal).toBeNull();
    });

    it("accepts both example requests", async () => {
      const subjects = await Promise.all([
        subjectFromWimse(get(), {
          trust: unverified,
          audience: "https://svcb.example.com/gimme-ice-cream",
          signsResponses: true,
        }),
        subjectFromWimse(post(SIGNED_POST.body), {
          trust: unverified,
          origin: "https://svcc.example.com",
          signsResponses: true,
        }),
      ]);
      expect(subjects.map((subject) => subject.principal?.id)).toStrictEqual([
        "wimse://example.com/svcA",
        "wimse://example.com/svcB",
      ]);
    });
  });
});
