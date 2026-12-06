---
"permdock": minor
---

`suspended_in_for` reads each membership source without its own tenant suspension filter, so the `suspended_in` claim lists suspended tenants when the sources declare `suspension` themselves; before, it was always empty. A source with `disabledAt` adds the `disabled_in` claim (`Subject.disabledIn`, `disabledIn` from `permdock_subject()`) for tenants where every membership row of the user is disabled, and doctor `PD145` names a stale `suspended_in_for` in the migrations.
