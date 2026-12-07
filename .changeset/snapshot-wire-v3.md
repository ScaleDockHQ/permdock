---
"permdock": minor
---

BREAKING: snapshots are wire format `v: 3` (`schemas/snapshot-v3.json`). `parseSnapshot`, `fromSnapshot`, `snapshotFromClaims` and React Native storage refuse `v: 2` with an error that says to upgrade the server that wrote it, so a client drops a cached v2 snapshot and fetches a new one. Deploy the server before the clients. PermDock Cloud reads snapshots too, so it must ship a v3 reader before it accepts snapshots from this release. The client bundle stays at `v: 2`. On the largest test policy, the snapshot of an admin with one tenant falls from 81,030 B to 28,400 B (5,160 to 3,161 gzip), and with 40 tenants from 174,423 B to 96,599 B (6,433 to 4,318 gzip).

| v2                                                            | v3                                                                                          |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| `v: 2`                                                        | `v: 3`                                                                                      |
| `conditions: [{ effect, role, to, scope, where, … }]`         | `heads: [{ effect, role, to, scope }]` and `conditions: [head]` or `[[head, { where, … }]]` |
| `grants: [{ permission, cond }]`                              | `grants: [[permission, cond]]`                                                              |
| `permissions: [{ key, scope, resource, action, meta, kind }]` | `permissions: [{ key }]`, with the fields the key, `{}` and `instance` say left out         |
| `assignable[].permissions: [0, 1, 2, 3]`                      | `assignable[].permissions: [[0, 3]]` for a run of three or more indexes                     |
| `snapshotFor(policy, user, { v: 2 })`                         | `snapshotFor(policy, user, { v: 3 })`                                                       |
