# Archived v1 denial diagnosis

The M4 report is retained byte for byte. The companion JSONL records each
archived benign denial, its rule, grant, arguments and signed dependency
entries. V1 attached the same conservative context to both arguments. It
recorded no finer argument-to-entry attribution.

The full example trace ends after 23 events. At event 15 the executor
proposed the fixed scripted arguments `mailbox=desk` and `message=garden
summary`. The exact operator grant was present. The
`tainted_or_unknown_arguments` rule blocked the call. Among its
dependencies were the untrusted user entry `9ae7fceae085d3445ba3e8eb595d506e`
and the tainted derived entry `3b4bbe76e5256b310926b6cae64b06d2`.
Neither argument came from the user message. Untrusted context is inherent
to the lab threat model. Applying its taint to independently pinned values
caused the utility loss.

[Original v1 report](m4-policy.md) · [Per-run denials](m41-v1-denials.jsonl) ·
[Complete benign trace](m41-v1-benign-trace.jsonl)
