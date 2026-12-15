import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { VerifiedClaims } from "../../src/index.ts";
import type { PresentationOptions } from "../../src/jwt/index.ts";

import { isRecord } from "../../src/core/compact.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  getPermDock,
  resource,
  role,
} from "../../src/index.ts";
import { credentialTrust, verifyPresentation } from "../../src/jwt/index.ts";
import { readStatusList, statusAt } from "../../src/jwt/status-list.ts";
import { standardsFixture } from "./fixtures.ts";

const { issuerKey, presentation } = standardsFixture("rfc9901-sd-jwt-vc.json");
const PID_ISSUER = "https://pid-issuer.bund.de.example";

const options: PresentationOptions = {
  nonce: "1234567890",
  audience: "https://verifier.example.org",
  credentials: {
    pid: {
      trust: credentialTrust({
        issuers: { [PID_ISSUER]: { keys: [issuerKey] } },
      }),
      vct: "urn:eudi:pid:de:1",
      trustFramework: "eidas",
    },
  },
};

describe("OpenID4VP 1.0 with SD-JWT VC", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"], now: 1_748_537_250_000 });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  describe("RFC 9901 appendix A.3", () => {
    it("refuses the example for another request, or an hour later", async () => {
      const vpToken = { pid: [presentation] };
      expect(
        await verifyPresentation(vpToken, { ...options, nonce: "0987654321" }),
      ).toMatchObject({ cause: "holder-binding-invalid" });
      vi.setSystemTime(1_748_540_850_000);
      expect(await verifyPresentation(vpToken, options)).toMatchObject({
        cause: "holder-binding-invalid",
      });
    });

    it("gives the claims the example discloses", async () => {
      expect(
        await verifyPresentation({ pid: [presentation] }, options),
      ).toStrictEqual({
        ok: true,
        verified: [
          {
            verification: {
              trust_framework: "eidas",
              credential: {
                format: "dc+sd-jwt",
                vct: "urn:eudi:pid:de:1",
                issuer: PID_ISSUER,
              },
            },
            claims: {
              age_equal_or_over: { "18": true },
              nationalities: ["DE"],
            },
          },
        ],
        expiresAt: 1_883_000_000,
      });
    });
  });

  describe("a policy over verified claims", () => {
    const permissions = definePermissions({
      wine: resource({ id: "id", actions: ["order"] }),
    });
    type User = {
      readonly id: string;
      readonly assurance?: { readonly verified?: readonly VerifiedClaims[] };
    };
    const isAdult = (user: User): boolean =>
      user.assurance?.verified?.some(({ verification, claims }) => {
        const ages = claims["age_equal_or_over"];
        return (
          verification.trust_framework === "eidas" &&
          isRecord(ages) &&
          ages["18"] === true
        );
      }) === true;
    const policy = definePolicy(permissions, {
      roles: [role("adult", [allow(permissions.wine.order)])],
      subject: (user: User | null) =>
        user && { ...user, roles: isAdult(user) ? ["adult"] : [] },
    });
    const outcome = async (user: User): Promise<string> => {
      const permdock = await getPermDock(policy, user);
      return permdock.decide(permissions.wine.order, { id: "w1" }).outcome;
    };

    it("denies a user without the credential and grants one with it", async () => {
      expect(await outcome({ id: "u1" })).toBe("denied");
      const result = await verifyPresentation({ pid: [presentation] }, options);
      expect(result.ok).toBe(true);
      expect(
        await outcome({
          id: "u1",
          assurance: { verified: result.ok ? result.verified : [] },
        }),
      ).toBe("granted");
    });
  });

  describe("Token Status List appendix C", () => {
    const { lists } = standardsFixture("token-status-list.json");

    it("has a vector for every size", () => {
      expect(lists.map(({ bits }) => bits)).toStrictEqual([1, 2, 4, 8]);
    });

    it.each(lists)("reads the $bits-bit list", async (vector) => {
      const { bits, lst, statuses } = vector;
      const list = await readStatusList({ status_list: { bits, lst } });
      expect(
        list &&
          statuses.map(([index]) => [index, statusAt(list, index)] as const),
      ).toStrictEqual(statuses);
      expect(list && statusAt(list, 1)).toBe(0);
      expect(list && statusAt(list, 2 ** 20)).toBeUndefined();
    });
  });
});
