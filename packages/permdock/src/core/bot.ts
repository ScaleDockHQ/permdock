import { ownGet } from "./paths.ts";

/** What a bot check judged the request to be. */
export type BotVerdictKind = "human" | "bot" | "verified-bot";

/**
 * The verdict `bot()` grantees read from `context.bot`. `name` and `category`
 * describe a verified bot, as the bot check reports them.
 */
export type BotVerdict = {
  readonly verdict: BotVerdictKind;
  readonly name?: string;
  readonly category?: string;
};

/** The `context` key that holds the request's `BotVerdict`. */
const BOT_CONTEXT_KEY = "bot";

/**
 * The verdict in `context.bot`; `undefined` when it is missing or malformed,
 * which a `bot()` grantee treats as a bot.
 */
export function botVerdict(
  context: Readonly<Record<string, unknown>> | undefined,
): BotVerdictKind | undefined {
  if (context === undefined) {
    return undefined;
  }
  const value: unknown = ownGet(context, BOT_CONTEXT_KEY);
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return undefined;
  }
  const verdict: unknown = ownGet(value, "verdict");
  return verdict === "human" || verdict === "bot" || verdict === "verified-bot"
    ? verdict
    : undefined;
}
