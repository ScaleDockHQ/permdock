import { describe, expect, it } from "vitest";

import type { BotIdResult } from "../../src/botid/index.ts";

import { botContext, botVerdictOf } from "../../src/botid/index.ts";

const base = { isHuman: false, isBot: false, isVerifiedBot: false };

describe(botVerdictOf, () => {
  it.each<{ name: string; result: BotIdResult; verdict: unknown }>([
    {
      name: "a human",
      result: { ...base, isHuman: true },
      verdict: { verdict: "human" },
    },
    {
      name: "a bot",
      result: { ...base, isBot: true },
      verdict: { verdict: "bot" },
    },
    {
      name: "a result that says both human and bot",
      result: { ...base, isHuman: true, isBot: true },
      verdict: { verdict: "bot" },
    },
    {
      name: "a result that says neither",
      result: base,
      verdict: { verdict: "bot" },
    },
    {
      name: "a verified bot with its name and category",
      result: {
        ...base,
        isBot: true,
        isVerifiedBot: true,
        verifiedBotName: "chatgpt-operator",
        verifiedBotCategory: "ai_assistant",
      },
      verdict: {
        verdict: "verified-bot",
        name: "chatgpt-operator",
        category: "ai_assistant",
      },
    },
    {
      name: "a verified bot without a name",
      result: { ...base, isBot: true, isVerifiedBot: true },
      verdict: { verdict: "verified-bot" },
    },
  ])("maps $name", ({ result, verdict }) => {
    expect(botVerdictOf(result)).toStrictEqual(verdict);
  });
});

describe(botContext, () => {
  it("returns the verdict under bot", async () => {
    await expect(
      botContext(async () => ({ ...base, isHuman: true })),
    ).resolves.toStrictEqual({ bot: { verdict: "human" } });
  });

  it("fails closed to a bot when the check throws", async () => {
    await expect(
      botContext(async () => {
        throw new Error("offline");
      }),
    ).resolves.toStrictEqual({ bot: { verdict: "bot" } });
  });

  it("fails closed to a bot when the check returns something else", async () => {
    // SAFETY: a malformed result, as a wrong function passed in could return.
    const check = (async () => ({ isHuman: "yes" })) as never;
    await expect(botContext(check)).resolves.toStrictEqual({
      bot: { verdict: "bot" },
    });
  });
});
