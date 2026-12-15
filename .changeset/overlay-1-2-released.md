---
"permdock": minor
---

`--overlay 1.2`, and `overlay({ version: "1.2" })` from `permdock/openapi`, write the released Overlay 1.2.0 instead of a pinned draft, and the output is validated against the official schema. The default stays Overlay 1.1, and its output does not change. Choose 1.2 only for an applier that reads it: one that skips `components.actions` publishes your operations without `security`.

**Breaking** only if you already use the drafts:

| Before                                               | After                                             |
| ---------------------------------------------------- | ------------------------------------------------- |
| `x-permdock-catalog.drafts.overlay` in a 1.2 Overlay | removed, since the output follows a released text |
| `DRAFT_PINS.overlay`                                 | removed                                           |
| `DRAFT_PINS.oas` is `3.3-dev@2026-09-01`             | `3.3-dev@aa2f6c0`                                 |

A committed `--overlay 1.2` Overlay and a `--target 3.3` document fail `--check` until you regenerate them.

`permdock doctor` PD012 now compares each pin with the one the CLI emits: it names a stale pin, and it no longer warns about a current one.
