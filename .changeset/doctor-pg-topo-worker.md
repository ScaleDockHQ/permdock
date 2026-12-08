---
"permdock": patch
---

`permdock doctor` runs PD125's pg-topo analysis on a worker thread beside the other checks when the result is not cached, which takes it off the run's wall time.
