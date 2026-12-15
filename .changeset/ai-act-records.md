---
"permdock": minor
---

`aiRecordSink` in `permdock/server` keeps the permission part of the log the EU AI Act asks of a high-risk AI system: each decision with its Article 12(2) purpose, who approved or stopped an action (Article 14), and a `retainUntil` at least 184 days away. With `doctor.aiRecords: true`, `permdock doctor` PD168 fails when no source uses it.
