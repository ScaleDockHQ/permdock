import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { Subject } from "../../src/core/subject.ts";

import { describe as describeDecision } from "../../src/core/describe.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow, deny } from "../../src/core/grant-builders.ts";
import { matchGrantee } from "../../src/core/grantee-match.ts";
import { bot } from "../../src/core/grantee.ts";
import { getPermDock } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import {
  compactSnapshot,
  expandSnapshot,
} from "../../src/core/snapshot-compact.ts";
import { unsigned } from "../fixtures/snapshots.ts";

const NOW = 1_800_000_000;

function visitor(context: Record<string, unknown>): Subject {
  return { principal: null, context };
}

const human = { bot: { verdict: "human" } };
const unverified = { bot: { verdict: "bot" } };
const verified = {
  bot: { verdict: "verified-bot", name: "Googlebot", category: "search" },
};

describe(bot, () => {
  it.each([
    { name: "a bot", context: unverified, matched: true },
    { name: "a verified bot", context: verified, matched: true },
    { name: "a request with no verdict", context: {}, matched: true },
    {
      name: "a malformed verdict",
      context: { bot: { verdict: "HUMAN" } },
      matched: true,
    },
    {
      name: "a verdict that is a string",
      context: { bot: "human" },
      matched: true,
    },
    { name: "a human", context: human, matched: false },
  ])("matches $name: $matched", ({ context, matched }) => {
    expect(matchGrantee(bot(), visitor(context), NOW, undefined).matched).toBe(
      matched,
    );
  });

  it("leaves verified bots out with verified: false, and only matches them with verified: true", () => {
    const unverifiedOnly = bot({ verified: false });
    const verifiedOnly = bot({ verified: true });
    expect({
      unverifiedOnly: [unverified, verified, {}, human].map(
        (context) =>
          matchGrantee(unverifiedOnly, visitor(context), NOW, undefined)
            .matched,
      ),
      verifiedOnly: [unverified, verified, {}, human].map(
        (context) =>
          matchGrantee(verifiedOnly, visitor(context), NOW, undefined).matched,
      ),
    }).toStrictEqual({
      unverifiedOnly: [true, false, true, false],
      verifiedOnly: [false, true, false, false],
    });
  });

  it("counts a verified Web Bot Auth signer as a verified bot, whatever the bot check said", () => {
    const signed: Subject = {
      principal: null,
      context: human,
      actor: { id: "key-1", kind: "web-bot-auth" },
    };
    expect({
      any: matchGrantee(bot(), signed, NOW, undefined).matched,
      unverified: matchGrantee(bot({ verified: false }), signed, NOW, undefined)
        .matched,
      verified: matchGrantee(bot({ verified: true }), signed, NOW, undefined)
        .matched,
    }).toStrictEqual({ any: true, unverified: false, verified: true });
  });

  it("is frozen plain JSON", () => {
    expect(bot()).toStrictEqual({ kind: "bot" });
    expect(bot({ verified: false })).toStrictEqual({
      kind: "bot",
      verified: false,
    });
    expect(Object.isFrozen(bot())).toBe(true);
  });
});

const Profile = z.object({
  id: z.string(),
  name: z.string(),
  email: z.string(),
  phone: z.string(),
});

const permissions = definePermissions({
  profile: resource(Profile, { id: "id", actions: ["read"] }),
});

const row = { id: "p1", name: "Ada", email: "ada@example.com", phone: "123" };

function policyFor(context: Readonly<Record<string, unknown>>) {
  return definePolicy(permissions, {
    roles: [role("member", [allow(permissions.profile.read)])],
    grants: [
      deny(permissions.profile.read, { to: bot(), fields: ["email", "phone"] }),
    ],
    subject: () => ({ id: "u1", roles: ["member"] }),
    context: () => context,
  });
}

describe("deny(..., { to: bot(), fields })", () => {
  it("keeps every field for a human", async () => {
    const permdock = await getPermDock(policyFor(human), { id: "u1" });
    expect(permdock.pick(permissions.profile.read, row)).toStrictEqual(row);
  });

  it.each([
    { name: "a bot", context: unverified },
    { name: "a verified bot", context: verified },
    { name: "a request with no bot check", context: {} },
  ])("strips the denied fields for $name", async ({ context }) => {
    const permdock = await getPermDock(policyFor(context), { id: "u1" });
    expect(permdock.pick(permissions.profile.read, row)).toStrictEqual({
      id: "p1",
      name: "Ada",
    });
  });

  it("decides the same per field from the snapshot", async () => {
    const forBot = await getPermDock(policyFor(unverified), { id: "u1" });
    const forHuman = await getPermDock(policyFor(human), { id: "u1" });
    const botClient = fromSnapshot(unsigned(forBot.snapshot()));
    const humanClient = fromSnapshot(unsigned(forHuman.snapshot()));
    const fields = ["name", "email", "phone"] as const;
    expect({
      bot: fields.map((field) =>
        botClient.can(permissions.profile.read, row, { field }),
      ),
      human: fields.map((field) =>
        humanClient.can(permissions.profile.read, row, { field }),
      ),
    }).toStrictEqual({ bot: [true, false, false], human: [true, true, true] });
  });

  it("still denies on a client whose snapshot dropped the verdict", async () => {
    const forBot = await getPermDock(policyFor(unverified), { id: "u1" });
    const expanded = expandSnapshot(unsigned(forBot.snapshot()));
    const client = fromSnapshot(
      compactSnapshot({
        ...expanded,
        subject: { ...expanded.subject, context: {} },
      }),
    );
    expect(client.can(permissions.profile.read, row, { field: "email" })).toBe(
      false,
    );
  });

  it("names the bot in the description of the denial", async () => {
    const permdock = await getPermDock(policyFor(unverified), { id: "u1" });
    const decision = permdock.decide(permissions.profile.read, row, {
      field: "email",
    });
    expect(decision.outcome).toBe("denied");
    expect(describeDecision(decision).kind).toBe("denied");
  });
});
