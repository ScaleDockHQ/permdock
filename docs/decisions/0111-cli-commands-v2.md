# 0111. `--help --json` prints `cli-commands-v2`

- Status: accepted
- Date: 2026-12-15
- Amends: [0068](./0068-cli-contract-3.md) (the last bullet of its decision)

## Context

Decision 0068 moved `permdock --json` to better-supabase's CLI contract 3 and left `--help --json` on `cli-commands-v1`. Contract 3 has a second version of that document too. It names the schema a command prints under `--json`, and it marks the options that take a secret.

## Decision

- `permdock --help --json` prints `cli-commands-v2` (`schemas/cli-commands-v2.json`). `result` is the URL of `cli-result-v2.json`. `cli-commands-v1.json` is deleted, as 0068 did with `cli-result-v1.json`.
- `secret: true` marks every `--*-stdin` option. Those are the only options that read a secret, and no option takes one as an argument.
- PermDock keeps its own shape for `examples`, `effects` and `config`. They describe PermDock's manifest, and better-supabase's schema does not cover them.

## Consequences

- A script that compares `$schema` with the v1 URL, or validates against the v1 file, changes to v2. Every v1 field is still there.
- An agent reads from one document which schema to expect and which option keeps a secret out of the command line.

## Alternatives considered

- Add both fields within v1: the rules of v1 allow it, but the two CLIs would then name one contract by two versions.
