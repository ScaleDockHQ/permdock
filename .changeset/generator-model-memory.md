---
"permdock": patch
---

`permdock generate` compiles shared conditions once per policy model and loads typed emitters only for projects that use them. The first run after upgrading may rebuild cached outputs because the local cache now reads model properties in their original order.
