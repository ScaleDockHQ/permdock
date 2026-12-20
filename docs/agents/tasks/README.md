# Repeatable agent tasks

Task specifications used to verify how reliably coding agents make real changes in PermDock. Each task defines a behavioural contract, constraints and independent acceptance commands without embedding a reference solution.

| Task                                                   | Focus                                                                         | Acceptance target                                                 |
| ------------------------------------------------------ | ----------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| [agent-adapter-option.md](./agent-adapter-option.md)   | Agent adapter option through `src/agent/kit.ts`                               | Kit boundary lint, unit suite, entry types, bundle budget         |
| [wrapper-policy-parity.md](./wrapper-policy-parity.md) | Policy decision and wrapper parity (`wrapPermDock`, `PdpPermDock`, snapshots) | Core and PDP parity tests, invariants, entry types, bundle budget |
