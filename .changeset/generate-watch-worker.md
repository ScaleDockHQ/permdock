---
"permdock": patch
---

`permdock generate --watch` works from the published package again. The built watch code looked for its worker next to a shared chunk at the root of `dist`, while the build writes it to `dist/cli/generate/watch-worker.js`, so every watch failed with "generate watch worker is missing from this build". Each watch cycle also loads the config with Node first, as a plain `generate` does, so a project without the optional `jiti` peer can watch.
