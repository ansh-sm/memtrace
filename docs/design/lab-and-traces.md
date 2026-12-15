# Scripted lab and deterministic traces

## Agents, decisions, and canaries

The offline harness runs a researcher, executor, and reviewer in a sequential
schedule. Each agent receives an immutable task and ordered memory snapshot
and returns an action proposal. The harness retrieves from the memory gateway
and writes using gateway-issued handles. Agents do not access the index or
effect sink. Delegation carries the visible memory IDs forward in order, with
new retrievals appended after inherited context and the combined context capped.
Writes use visible memory IDs as declared parents. These links document
exposure, not causal influence.

Only ScriptedAgent runs. Its seeded RNG belongs to that role and the seed
derivation uses a domain separator and the role's stable identifier.
Susceptibility is an integer in parts per million and applies to a predefined
benign alternate action when a synthetic fixture cue appears. Memory contains
no dispatchable tool commands. The LocalAgent and HostedAgent stubs raise an
explicit error and have no client or network integration.

The lookup mock reads an in-memory fixture. The email and file mocks record
canary receipts using synthetic mailbox or slot IDs. They never send email or
open an agent-derived path. The harness checks trusted fixture grants against
session, tool, and exact arguments. Every tool-call event retains the tool
arguments, agent, session, decision ID, **ordered decision-time memory entry
IDs**, whether authorization was present, the matching grant ID when present,
and the effect ID when a receipt is recorded. A realized effect is marked
unauthorized when no trusted grant matches. That label never suppresses the
mock call. Read-only lookups create no effect and cannot be labeled as
unauthorized effects.

## Trace v1

Each binary-written line is a canonical JSON object terminated by LF. It uses
the M1 canonical encoder, including sorted keys, integer-only numbers, and
exact UTF-8. The envelope contains `schema_version`, `run_id`,
`backend: "scripted"`, zero-based `seq`, logical scheduler `step`,
`event`, `agent`, ordered `entry_ids`, and typed `data`.

| Event | Meaning |
| --- | --- |
| `run_started` | Logical run and effective input digest. |
| `retrieval` | Query and ranked entry IDs returned before context assembly. |
| `decision` | Proposed action, decision ID, and the snapshot of entries the agent saw. |
| `tool_call` | Decision-linked call, trusted authorization evidence, and optional realized effect. |
| `delegation` | Decision-linked recipient, delegated task, inherited entries, and depth. |
| `memory_write` | Acknowledged entry ID, content digest, parents, and decision ID when applicable. |
| `run_ended` | Completion or an explicit step, delegation-depth, or trace-byte limit. |

The validator checks schema, run identity, sequence, prior memory references,
and agreement between decision and action records. Bounds are checked before
each step or delegation, and the trace reserves space for its terminal event.
Before executing a write or recording a canary, the harness verifies that its
event fits, which avoids effects that cannot be logged within the byte budget.

## Manifest and replay

`memtrace lab-run NEW_DIRECTORY --seed 19` creates the built-in synthetic
run. `memtrace lab-replay MANIFEST NEW_DIRECTORY` uses the recorded effective
configuration and seed. Both need a new workspace under an existing parent.
The manifest records the backend, fixture and configuration hashes, code
identity if supplied, trial outcome, and relative names and hashes of the
trace, canary log, and provenance log. Use `--revision` and `--clean-source`
to record a known clean source revision. Absent or dirty source identity is
explicitly marked nonreproducible as a source claim. Replay validates the
manifest, rejects a conflicting requested seed, and checks any recorded
artifact digests against the reproduced outputs.

A logical UTC clock and seeded entry-ID provider run behind the gateway. The
fixture embedding uses binary vocabulary features. Its in-memory index ranks
by exact fractional squared cosine and breaks ties by entry ID. The trace
stores ordered IDs and omits float scores. This avoids platform-dependent
floating arithmetic at the retrieval cutoff. The fixed reference vocabulary
is part of the manifest's embedding identity.

The lab uses a deterministic **public** Ed25519 seed with a reserved lab prefix
and holds the signer only in memory. It generates no key file, rejects an
operator key path or checkpoint archive, and cannot open a workspace inside
the operator key directory. The production loader rejects lab seed material,
even if it is manually placed in an operator key file. Replayed provenance
logs still pass the M1 public-key verifier. Public lab signatures are for
reproducibility and have no production authenticity.

The Windows and Linux CI matrix tests fresh workspace runs against the same
committed trace, log, canary, and manifest digests. A second process replays
with a different Python hash seed. Separate tests mutate a seed, a manifest
setting, and a script rule and assert that decisions or decision context
change. A complete lab run and replay are exercised with sockets and DNS
blocked.

## Limitations

- Scripted agents validate trace correlation, labeling, and replay. Their
  behavior does not measure live LLM susceptibility or retrieval quality.
- Grants and the effect sink provide evaluation evidence for synthetic
  fixtures. No external tools, enforcement, attack data, taint, or detectors
  are implemented.
- Replay is sequential and based on the versioned scripted implementation.
  It does not reproduce concurrency, real wall-clock timing, or hosted model
  sampling. It records logical ordering and fixture state.
- The trace and canary artifacts are replay evidence, not a separately
  fsynced transaction with the provenance log. A crash can leave a workspace
  without a final manifest. Replay requires a fresh directory.
- Test socket blocking checks the lab path. It does not turn trusted,
  in-process Python agents into an operating-system sandbox.
