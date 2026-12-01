---
"permdock": patch
---

`permdock doctor` runs faster on a large project and reports the same findings. It reads source trees through oxc-parser's raw transfer where the platform supports it, and reads the schema files' tables and the manifest's table reads once per run instead of once per check.
