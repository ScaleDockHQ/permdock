---
"permdock": minor
---

The `permdock/ssf` receiver handles four more RISC 1.0 events. `identifier-recycled` ends every session of the account and cancels its pending approvals, because the email address or phone number belongs to another person now. `identifier-changed`, `account-enabled` and `account-credential-change-required` make open connections resolve their subject again. `ssfTransmitter` lists them in its default `events_supported`.
