---
"permdock": patch
---

`permdock doctor` and `permdock collect` parse a source file, read it and drop the tree before the next one, and a doctor check skips the parse of a file that cannot spell the name it looks for. On a project of 8,404 source files the doctor's peak memory fell from 9.15 GB to 2.36 GB, so it finishes at Node's default heap.
