# 0115. Cedar gets the names and a comparison, never a translated policy

- Status: accepted
- Date: 2026-12-15

## Context

Gateways that decide in Cedar sit in front of applications that decide with PermDock, so one permission is written twice. Roadmap item 4 (#309) asks for a Cedar export. Deny overrides allow in both systems, but a PermDock condition can read relations, approvals, delegation and a missing field in ways a Cedar expression does not.

## Decision

`permdock cedar schema` writes entity types and actions from the catalog. `permdock cedar check` compares the roles and actions of a Cedar policy set with the policy and reports where Cedar permits more. Both use Cedar's JSON formats (`packages/permdock/src/cli/cedar`), and `check` treats a condition it does not evaluate as true. No policy is generated or imported.

## Consequences

Users convert `.cedar` files with the Cedar CLI first. Rows are not compared, and a Cedar policy that denies more is not reported. The schema leaves `context` empty and leaves out fields Cedar has no type for. The tests assert the documented JSON shape, not the output of a Cedar parser. Generating policies from portable grants stays open under #309.

## Alternatives considered

- **Compile grants to Cedar policies.** A wrong translation permits in silence, and the operators do not match one to one.
- **`@cedar-policy/cedar-wasm` as an optional peer.** It would read `.cedar` text directly, but adds 13.5 MB for a format the Cedar CLI already converts, and evaluating a policy for an unknown row gives residuals that need the same reading of roles.
- **Report every difference.** A gateway that denies more is safe and common, so the report would be noise.
