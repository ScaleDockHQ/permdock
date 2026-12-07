---
"permdock": minor
---

`permdock doctor` and `permdock generate` parse each SQL file once per run and keep the facts they derive from it, and pg-topo's analysis for PD125, in `node_modules/.cache/permdock`, so a run over an unchanged schema reads it from there. On a project with 537 tables and 9,000 source files the doctor's peak memory fell from 3.1 GB to about 1.7 GB on a cold run and 1.2 GB when the cache is warm, and its CPU time from 52 s to 34 s cold and 16 s warm. `permdock doctor --profile` prints the time of each check, `--no-cache` and `--cache-dir` work as on `generate`, `doctor.actionGuards` accepts `*` in a name (`"tenant*Action"`), and PD116 passes a Server Action that reaches a guard through a function of the same module.
