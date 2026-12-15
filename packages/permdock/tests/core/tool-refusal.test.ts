import { describe, expect, it } from "vitest";

import type { Denial } from "../../src/core/decision.ts";

import { describe as describeDecision } from "../../src/core/describe.ts";
import { assurance, plan } from "../../src/core/grantee.ts";
import { problemDetails } from "../../src/core/problem-details.ts";
import { deniedToolRefusal } from "../../src/core/tool-refusal.ts";
import { permissions } from "../fixtures/quick-start.ts";

const resource = { type: "post", id: "p1" };

describe(deniedToolRefusal, () => {
  it.each<[string, Denial, string, number]>([
    [
      "a plain denial",
      { role: "member", reason: "condition" },
      "https://permdock.com/problems/denied",
      403,
    ],
    [
      "a step-up",
      {
        role: null,
        reason: "insufficient-user-authentication",
        to: assurance({ acr: "urn:mfa" }),
      },
      "https://permdock.com/problems/step-up-required",
      401,
    ],
    [
      "a missing plan",
      { role: null, reason: "not-entitled", to: plan("pro") },
      "https://permdock.com/problems/not-entitled",
      403,
    ],
    [
      "an exhausted limit",
      { role: null, reason: "limit" },
      "https://permdock.com/problems/rate-limited",
      429,
    ],
    [
      "an anonymous caller",
      { role: null, reason: "anonymous" },
      "about:blank",
      401,
    ],
  ])(
    "%s is the problem HTTP sends, with the decision",
    (_, denial, type, status) => {
      const decision = {
        outcome: "denied" as const,
        denials: [denial],
        alternatives: [permissions.post.read],
      };
      const { structured } = deniedToolRefusal(
        decision,
        permissions.post.update,
        resource,
      );
      const http = problemDetails({
        decision,
        detail: describeDecision(decision).detail,
        permission: "post.update",
      });
      expect(structured).toMatchObject({
        type,
        status,
        title: http.title,
        detail: http.detail,
        outcome: "denied",
        permission: "post.update",
        resource,
        alternatives: ["post.read"],
      });
      expect(structured["denials"]).toHaveLength(1);
    },
  );
});
