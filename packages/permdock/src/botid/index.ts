import type { BotVerdict } from "../core/bot.ts";

export type { BotVerdict, BotVerdictKind } from "../core/bot.ts";

/**
 * What `checkBotId()` from `botid/server` resolves to. Structural, so this
 * entry imports nothing from `botid` at run time or for its types.
 */
export type BotIdResult = {
  readonly isHuman: boolean;
  readonly isBot: boolean;
  readonly isVerifiedBot: boolean;
  readonly verifiedBotName?: string | undefined;
  readonly verifiedBotCategory?: string | undefined;
  readonly bypassed?: boolean;
};

/** `checkBotId` from `botid/server`, or any function with its result. */
export type BotIdCheck = () => Promise<BotIdResult>;

/**
 * The `BotVerdict` of one BotID result. Only a result that says human and not
 * bot is `human`; a verified bot is `verified-bot`; anything else is `bot`.
 */
export function botVerdictOf(result: BotIdResult): BotVerdict {
  if (result.isVerifiedBot === true) {
    const name = nonEmpty(result.verifiedBotName);
    const category = nonEmpty(result.verifiedBotCategory);
    return Object.freeze({
      verdict: "verified-bot" as const,
      ...(name === undefined ? {} : { name }),
      ...(category === undefined ? {} : { category }),
    });
  }
  if (result.isHuman === true && result.isBot !== true) {
    return HUMAN;
  }
  return BOT;
}

/**
 * Runs the BotID check and returns `{ bot }` for an adapter's `context` hook,
 * which `bot()` grantees read. A check that throws or returns something else
 * than a result gives `{ verdict: 'bot' }`, so denies for bots still apply.
 *
 * ```ts
 * import { checkBotId } from "botid/server";
 * import { botContext } from "permdock/botid";
 *
 * createPermDock(policy, { context: () => botContext(checkBotId) });
 * ```
 */
export async function botContext(
  check: BotIdCheck,
): Promise<{ readonly bot: BotVerdict }> {
  try {
    const result: unknown = await check();
    return { bot: isResult(result) ? botVerdictOf(result) : BOT };
  } catch {
    return { bot: BOT };
  }
}

const HUMAN: BotVerdict = Object.freeze({ verdict: "human" as const });
const BOT: BotVerdict = Object.freeze({ verdict: "bot" as const });

function nonEmpty(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function isResult(value: unknown): value is BotIdResult {
  if (value === null || typeof value !== "object") {
    return false;
  }
  // SAFETY: value is a non-null object; each field is read as unknown and checked below.
  const record = value as Record<string, unknown>;
  return (
    typeof record["isHuman"] === "boolean" &&
    typeof record["isBot"] === "boolean" &&
    typeof record["isVerifiedBot"] === "boolean"
  );
}
