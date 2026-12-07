---
"permdock": minor
---

Redact UI by role, plan and bot verdict.

- `useRedaction(permission, row)` in `permdock/react`, `permdock/react-native`, `permdock/vue` and `permdock/solid` (`redaction` in `permdock/svelte`) decides each field of a row against the snapshot: `visible(field)` and `field(field)` with `reason` and `upgrade`, for a placeholder in place of each field a grant's `fields` hides. Pair it with `pick` on the server, so a hidden value is never sent.
- `bot({ verified? })` is a grantee for automated visitors. It reads `context.bot` and matches every request not judged `human`, a missing verdict included, so `deny(permission, { to: bot(), fields })` fails closed. A verified Web Bot Auth signer counts as a verified bot. `permdock rls generate` refuses a grant limited to `bot()`.
- `permdock/botid` adds `botContext(checkBotId)`, which turns a Vercel BotID check into `{ bot }` for an adapter's `context` hook, and `botVerdictOf`. It imports nothing from `botid`.
- The `@permdock` registry adds the `redacted-field` and `redacted-block` recipes, which draw a blurred placeholder and never the hidden value.
