import type { CaepEventName, RiscEventName, SsfEventName } from "./types.ts";

export const BACKCHANNEL_LOGOUT_EVENT =
  "http://schemas.openid.net/event/backchannel-logout";

/** SSF 1.0 section 8.1.4.1. */
export const VERIFICATION_EVENT =
  "https://schemas.openid.net/secevent/ssf/event-type/verification";

export const CAEP_PREFIX =
  "https://schemas.openid.net/secevent/caep/event-type/";
export const RISC_PREFIX =
  "https://schemas.openid.net/secevent/risc/event-type/";

/** What each event does to the subject's open sessions. */
type Effect = "revoke-account" | "revoke-session" | "revalidate" | "none";

const CAEP_EFFECTS: ReadonlyMap<CaepEventName, Effect> = new Map([
  ["session-revoked", "revoke-session"],
  ["credential-change", "revalidate"],
  ["assurance-level-change", "revalidate"],
  ["token-claims-change", "revalidate"],
  ["device-compliance-change", "none"],
  ["session-established", "none"],
  ["session-presented", "none"],
  ["risk-level-change", "none"],
]);

/**
 * A recycled identifier belongs to somebody else now, so every session opened
 * under it ends. `account-enabled` only revalidates: an event never restores
 * access by itself.
 */
const RISC_EFFECTS: ReadonlyMap<RiscEventName, Effect> = new Map([
  ["account-credential-change-required", "revalidate"],
  ["account-disabled", "revoke-account"],
  ["account-enabled", "revalidate"],
  ["account-purged", "revoke-account"],
  ["identifier-changed", "revalidate"],
  ["identifier-recycled", "revoke-account"],
  ["credential-compromise", "revoke-account"],
]);

const EFFECTS: ReadonlyMap<string, Effect> = new Map<string, Effect>([
  ...CAEP_EFFECTS,
  ...RISC_EFFECTS,
]);

const CAEP_NAMES = [...CAEP_EFFECTS.keys()];
const RISC_NAMES = [...RISC_EFFECTS.keys()];

/** The CAEP or RISC name of an event URI PermDock knows, else `undefined`. */
export function eventName(uri: string): SsfEventName | undefined {
  if (uri.startsWith(CAEP_PREFIX)) {
    const name = uri.slice(CAEP_PREFIX.length);
    return CAEP_NAMES.find((known) => known === name);
  }
  if (uri.startsWith(RISC_PREFIX)) {
    const name = uri.slice(RISC_PREFIX.length);
    return RISC_NAMES.find((known) => known === name);
  }
  return undefined;
}

/** Every CAEP and RISC event URI PermDock's receiver handles. */
export function knownEventTypes(): readonly string[] {
  return [
    ...CAEP_NAMES.map((name) => `${CAEP_PREFIX}${name}`),
    ...RISC_NAMES.map((name) => `${RISC_PREFIX}${name}`),
  ];
}

/** What the event named `name` does to open sessions; nothing when unknown. */
export function effectOf(name: string): Effect {
  return EFFECTS.get(name) ?? "none";
}
