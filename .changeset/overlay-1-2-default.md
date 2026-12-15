---
"permdock": minor
---

**Breaking:** `permdock openapi emit --kind overlay` and `overlay()` from `permdock/openapi` write an Overlay 1.2.0. The specification was released on 22 September 2026. Each operation is now a reference to a reusable action under `components.actions`; the fields it applies are the same.

Before you upgrade, check that the tool that applies the Overlay reads Overlay 1.2. A tool that skips `components.actions` publishes your operations without `security`. If it reads only 1.1, pass `--overlay 1.1`, or `version: "1.1"` to `overlay()`, and the output stays as it was. Otherwise run the command once without `--check` and commit the new file.

| Before                              | After                                             |
| ----------------------------------- | ------------------------------------------------- |
| `--kind overlay` (1.1 output)       | `--kind overlay --overlay 1.1`                    |
| `overlay({ ... })` (1.1 output)     | `overlay({ ..., version: "1.1" })`                |
| `--overlay 1.2`                     | `--kind overlay`                                  |
| `x-permdock-catalog.drafts.overlay` | removed, since the output follows a released text |
| `DRAFT_PINS.overlay`                | removed                                           |

The 1.2 output is validated against the official schema, as the 1.1 output was.

The OpenAPI 3.3 pin moves to `3.3-dev@aa2f6c0`, so a `--target 3.3` document fails `--check` until you regenerate it. `permdock doctor` PD012 now compares each pin with the one the CLI emits: it names a stale pin, and it no longer warns about a current one.
