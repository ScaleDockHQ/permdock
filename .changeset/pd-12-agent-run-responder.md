---
"permdock": minor
---

The agent adapters take a `run` option, `(ctx) => ({ requestedBy, continuedBy? })`, read from the application's run state. A run is decided with the grants of the person who answered an intervention (`continuedBy`), or else of the person who started it (`requestedBy`), still met with the agent's template. A subject that is not that person, a malformed run or a throwing option denies every decision with `no-delegation`. Decision events carry both ids as `subject.actor.run`, an optional field of `decision-event-v1` that PermDock Cloud can store and show. `AgentRun` is exported from `permdock` and `permdock/agent`.
