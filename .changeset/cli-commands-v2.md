---
"permdock": minor
---

**Breaking:** `permdock --help --json` prints `cli-commands-v2`, the command list of the CLI contract PermDock shares with better-supabase. It adds `result`, the URL of the schema a command's `--json` output follows, and `secret: true` on each option that reads a secret. No v1 field changes.

| Before                                              | After                                               |
| --------------------------------------------------- | --------------------------------------------------- |
| `permdock/schemas/cli-commands-v1.json`             | `permdock/schemas/cli-commands-v2.json`             |
| `https://permdock.com/schemas/cli-commands-v1.json` | `https://permdock.com/schemas/cli-commands-v2.json` |

A script that validates the output, or compares its `$schema`, moves to the v2 file and URL.
