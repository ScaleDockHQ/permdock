---
"permdock": patch
---

Agent mode detects GitHub Copilot CLI from `COPILOT_CLI` and `COPILOT_AGENT_SESSION_ID`, the variables Copilot CLI sets on the commands it runs, instead of `COPILOT_MODEL`, `COPILOT_ALLOW_ALL` and `COPILOT_GITHUB_TOKEN`, which people export in their shell profile.
