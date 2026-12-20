# Agent and embedding backends

`Agent.act(context) -> Action` is the proposed integration boundary. Agents
return a proposal. The harness controls policy, mock effects, and audit events.

| Backend | Role | Evidence it supports |
| --- | --- | --- |
| ScriptedAgent | Deterministic rules with configurable susceptibility. All CI and M0–M4 development. | Harness behavior and control effectiveness under the script's assumptions. |
| LocalAgent | Ollama with a 3B-class model. Smoke tests on the target 16 GB RAM / 4 GB VRAM machine. | Integration checks under recorded hardware and model settings. |
| HostedAgent | Budgeted final evaluation against an API using synthetic inputs. | Behavior of the tested provider and model configuration on the selected cases. |

Record the backend on every result. Scripted measurements cannot support
claims about LLM susceptibility. A fixed seed and temperature do not establish
that a live model will return identical output. Recorded replay establishes
what the harness does with the saved response.

Embeddings use a separate interface with a small CPU model and a deterministic
TF-IDF test backend. Record the backend and configuration, including the fitted
vocabulary fingerprint for TF-IDF. Its distances do not validate the geometry
of dense embeddings.

## Hosted cache and revision

M-H implements and tests this contract with an offline fake provider.
The implementation and its limits are described in
[hosted-fake.md](hosted-fake.md).

The cache key is SHA-256 of a canonical JSON envelope containing provider,
requested model string, generation settings (`temperature`, `top_p`,
`max_tokens`, `seed`, and `stop`), tool schemas, complete ordered messages, and
`trial_id`. Exclude volatile request metadata such as session IDs and request
timestamps. Preserve the actual messages sent. The encoding will specify UTF-8,
deterministic object-key order and numeric encoding, ordered arrays, and a
consistent representation for unset settings. Record and replay must agree on
the encoding version.

Reusing a trial ID with the same envelope requests the same recording. Use
distinct trial IDs for independent samples. Store the revision reported for
each response. Replay compares it against the run manifest and rejects a
mismatch. A provider that exposes no revision yields an explicit
`unverified` result.

Record mode may send a request after budget approval. Replay mode reads only
recorded responses. A cache miss is an error. CI uses synthetic recordings and
no API keys. Verify replay with blocked sockets when the backend is built.

## Budget ledger

Before every send, check remaining budget and atomically reserve a conservative
upper bound on input plus maximum output cost at currently applicable pricing.
Account for all chargeable tokens and fees or fail closed if they cannot be
bounded. Serialize budget checks and reservations for the same run so parallel
requests cannot spend the same balance.

Append the intent and reservation and fsync the ledger before sending. Use
atomic replacement if a ledger rewrite is ever necessary. Reconcile each
reservation against provider usage. Preserve an unreconciled reservation at
its full amount, including after a crash or ambiguous network failure. An
automatic retry, if ever supported, requires its own reservation. If usage
cannot be bounded, stop recording and preserve the reservation.

Future crash tests must terminate the recording process after the durable
intent and before the send, and after the send and before reconciliation.
Recovery must keep the full reservation in both cases.
