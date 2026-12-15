---
"permdock": minor
---

**Breaking:** `toOcsf` writes the actor as `actor.application`. OCSF 1.9 deprecates `actor.app_name`, which is gone from the projection. Update the SIEM mappings, saved searches and detections that read it.

| Before           | After                   |
| ---------------- | ----------------------- |
| `actor.app_name` | `actor.application.uid` |

An event caused by an AI agent also carries the `ai_operation` profile: `metadata.profiles` is `["ai_operation"]`, `ai_agent.uid` is the agent, and `delegation.uid` is the API key the agent acted with, when there is one. Other actors have none of the three.
