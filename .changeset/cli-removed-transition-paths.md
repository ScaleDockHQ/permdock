---
"permdock": minor
---

BREAKING: the CLI drops two transition paths. A generate command removed in 0.26 is now an ordinary unknown command, and `--confirm` is an ordinary unknown flag (`unknown_flag`, exit 2) instead of `flag_renamed`. The `flag_renamed` reason stays in `cli-result-v2.json` because better-supabase's CLI contract defines it, but PermDock no longer sends it.

| Removed                                                     | Use instead                             |
| ----------------------------------------------------------- | --------------------------------------- |
| `permdock rls generate`                                     | `permdock generate --only rls`          |
| `permdock powersync generate`                               | `permdock generate --only powersync`    |
| `permdock openapi emit`                                     | `permdock generate --only openapi`      |
| `permdock gen`                                              | `permdock generate`                     |
| `permdock scim`, `permdock scim generate`                   | `permdock generate --only scim`         |
| `permdock supabase hook`, `permdock supabase hook generate` | `permdock generate --only supabaseHook` |
| `--confirm <digest>`                                        | `--yes --effects-digest <digest>`       |
