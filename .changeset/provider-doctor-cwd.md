---
"permdock": minor
---

`authorizationProvider` runs `permdock doctor` from the folder of `permdock.config.ts` when it sits below the Supabase project. `permdock supabase inspect` writes that folder as the manifest's `project.dir`, the doctor command adds `--cwd` with it, and `doctor: { cwd }` sets the folder by hand.
